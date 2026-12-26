"""LLM 클라이언트 (P5): 타임아웃·재시도·호출 상한·비용 로그.

LlmClient.call(prompt, *, max_tokens, purpose) → dict
  {text, input_tokens, output_tokens, latency_ms, model, ok, error_type}

analyst.py의 make_client()가 이 클라이언트를 반환하도록 연결한다.
messages.create() 호환 레이어를 통해 analyst.analyze()는 코드 변경 없이 그대로 동작한다.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]

_DEFAULT_MODEL = "claude-haiku-5-5"
_DEFAULT_CURSOR_MODEL = "composer-2.5"
_DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
_DEFAULT_TIMEOUT = 10.0        # analyst.TIMEOUT_SEC와 동일
_DEFAULT_CURSOR_TIMEOUT = 60.0
_DEFAULT_GEMINI_TIMEOUT = 15.0
_DEFAULT_MAX_RETRIES = 2
_DEFAULT_CURSOR_MAX_RETRIES = 0
_DEFAULT_GEMINI_MAX_RETRIES = 1
_DEFAULT_MAX_CALLS = 50
_GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
_GEMINI_MODEL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_RETRY_SLEEP = (1.0, 2.0)      # 1차 재시도 1 s, 2차 2 s
_DEFAULT_LOG_DIR = ROOT / "data" / "llm_logs"
_LOG_FILE = "calls.jsonl"


def _retry_on(exc: BaseException) -> bool:
    """재시도 대상 예외인지.
    인증(401)·형식(400) 오류는 재시도하지 않는다.
    타임아웃·429·5xx는 재시도한다.
    """
    name = type(exc).__name__
    if name in ("AuthenticationError", "BadRequestError",
                "PermissionDeniedError", "UnprocessableEntityError"):
        return False
    if hasattr(exc, "status_code"):
        sc = exc.status_code
        return sc == 429 or sc >= 500
    return True


class _LlmError(Exception):
    """messages.create() 호환 레이어가 올리는 내부 예외. error_type을 담는다."""
    def __init__(self, error_type: str):
        super().__init__(error_type)
        self.error_type = error_type


class RateLimiter:
    """최근 60초 호출 수를 한도 안으로 유지한다. rpm이 0이면 제한 없음.

    Gemini 무료 등급은 분당 약 15회를 넘으면 429를 돌려준다(2026-12-26 실측). 넘겨서 실패하는 것보다
    기다렸다가 그 순간 가장 의심스러운 창을 묻는 편이 낫다.
    """
    def __init__(self, rpm: int):
        self.rpm = rpm
        self._sent: list[float] = []

    def ready(self, now: float) -> bool:
        self._sent = [t for t in self._sent if now - t < 60.0]
        return self.rpm <= 0 or len(self._sent) < self.rpm

    def note(self, now: float) -> None:
        self._sent.append(now)


def default_rpm(provider: str | None) -> int:
    """분당 호출 한도. LLM_RPM으로 바꿀 수 있다(유료 등급이면 크게)."""
    raw = os.environ.get("LLM_RPM", "").strip()
    if raw.isdigit():
        return int(raw)
    return 14 if provider == "gemini" else 0


_LOG_LOCK = threading.Lock()


class _GeminiHttpError(Exception):
    """Gemini REST 오류. status_code로 재시도 여부를 가른다. 본문·키는 담지 않는다."""
    def __init__(self, status_code: int):
        super().__init__(f"gemini_http_{status_code}")
        self.status_code = status_code


class _MessagesShim:
    """anthropic.messages.create() 인터페이스를 흉내내는 호환 레이어.

    analyst.analyze()가 기존 코드 그대로 client.messages.create(...)를 호출할 수 있게 한다.
    성공 시 anthropic 응답과 같은 SimpleNamespace를 반환한다.
    실패 시 _LlmError를 올려 analyze()의 except 블록이 템플릿으로 대체하게 한다.
    """

    def __init__(self, client: "LlmClient"):
        self._c = client

    def create(self, *, model: str, max_tokens: int,
               system: str | None = None,
               messages: list | None = None) -> SimpleNamespace:
        prompt = ((messages or [{}])[-1]).get("content", "")
        result = self._c.call(prompt, max_tokens=max_tokens,
                              purpose="alert_analysis",
                              model=model, system=system)
        if not result["ok"]:
            raise _LlmError(result["error_type"])
        return SimpleNamespace(
            content=[SimpleNamespace(text=result.get("text", ""))],
            usage=SimpleNamespace(
                input_tokens=result.get("input_tokens", 0),
                output_tokens=result.get("output_tokens", 0),
            ),
        )


def _gemini_text(payload: dict) -> str:
    """generateContent 응답에서 텍스트만 꺼낸다."""
    cands = payload.get("candidates") or []
    if not cands or not isinstance(cands[0], dict):
        return ""
    parts = ((cands[0].get("content") or {}).get("parts") or [])
    return "".join(
        str(p.get("text") or "") for p in parts if isinstance(p, dict)
    ).strip()


def _cursor_prompt(message: str, *, api_key: str, model: str, timeout: float,
                   Agent, AgentOptions, LocalAgentOptions):
    """빈 임시 폴더에서 도구 없이 한 번만 호출한다. 제한 시간을 넘기면 TimeoutError."""
    import tempfile
    from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout

    def _run():
        with tempfile.TemporaryDirectory(prefix="llm-cursor-") as cwd:
            return Agent.prompt(
                message,
                AgentOptions(
                    api_key=api_key,
                    model=model,
                    tools=[],
                    local=LocalAgentOptions(cwd=cwd),
                ),
            )

    with ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(_run)
        try:
            return fut.result(timeout=timeout)
        except FuturesTimeout as exc:
            raise TimeoutError("cursor_timeout") from exc


class LlmClient:
    """재시도·호출 상한·로그를 갖춘 LLM 클라이언트.

    환경 변수:
      LLM_TIMEOUT_SEC   타임아웃 (Anthropic 기본 10.0, Gemini 기본 15.0, Cursor 기본 60.0)
      LLM_MAX_RETRIES   최대 재시도 횟수 (Anthropic 기본 2, Gemini 기본 1, Cursor 기본 0)
      LLM_MAX_CALLS     총 호출 상한 (기본 50); 초과 시 error_type="cap"
      LLM_MODEL         모델 이름 (Anthropic 기본 claude-haiku-5-5,
                        Gemini 기본 gemini-3.5-flash-lite, Cursor 기본 composer-2.5)
      LLM_PROVIDER      auto | anthropic | gemini | cursor
    """

    def __init__(self, key: str, *, provider: str = "anthropic",
                 _log_dir: Path | None = None):
        self._key = key
        self._provider = provider
        if provider == "cursor":
            default_model, default_timeout, default_retries = (
                _DEFAULT_CURSOR_MODEL, _DEFAULT_CURSOR_TIMEOUT, _DEFAULT_CURSOR_MAX_RETRIES)
        elif provider == "gemini":
            default_model, default_timeout, default_retries = (
                _DEFAULT_GEMINI_MODEL, _DEFAULT_GEMINI_TIMEOUT, _DEFAULT_GEMINI_MAX_RETRIES)
        else:
            default_model, default_timeout, default_retries = (
                _DEFAULT_MODEL, _DEFAULT_TIMEOUT, _DEFAULT_MAX_RETRIES)
        self._model = os.environ.get("LLM_MODEL", default_model)
        self._timeout = float(os.environ.get("LLM_TIMEOUT_SEC", default_timeout))
        self._max_retries = int(os.environ.get("LLM_MAX_RETRIES", default_retries))
        self._max_calls = int(os.environ.get("LLM_MAX_CALLS", _DEFAULT_MAX_CALLS))
        self._log_dir = _log_dir or _DEFAULT_LOG_DIR
        self.messages = _MessagesShim(self)

    def _count_today(self) -> int:
        """오늘 날짜의 실제 API 호출 수 (cap 항목 제외)."""
        f = self._log_dir / _LOG_FILE
        if not f.exists():
            return 0
        today = time.strftime("%Y-%m-%d")
        count = 0
        try:
            for line in f.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                rec = json.loads(line)
                rec_date = time.strftime("%Y-%m-%d",
                                         time.localtime(rec.get("ts", 0)))
                if rec_date == today and rec.get("error_type") != "cap":
                    count += 1
        except (OSError, json.JSONDecodeError):
            pass
        return count

    def call(self, prompt: str, *, max_tokens: int, purpose: str,
             model: str | None = None,
             system: str | None = None) -> dict:
        """API 호출 (재시도·상한 포함).

        반환:
          text            str    모델 응답 텍스트 (실패 시 "")
          input_tokens    int    입력 토큰 수
          output_tokens   int    출력 토큰 수
          latency_ms      float  총 소요 시간 (ms)
          model           str    사용한 모델
          ok              bool   성공 여부
          error_type      str    실패 종류 ("cap" / 예외 클래스 이름 / "")
        """
        use_model = model or self._model

        if self._count_today() >= self._max_calls:
            self._write_log(ts=time.time(), purpose=purpose, model=use_model,
                            ok=False, error_type="cap",
                            input_tokens=0, output_tokens=0,
                            latency_ms=0.0, retries=0)
            return {"text": "", "input_tokens": 0, "output_tokens": 0,
                    "latency_ms": 0.0, "model": use_model,
                    "ok": False, "error_type": "cap"}

        if self._provider == "cursor":
            return self._call_cursor(prompt, max_tokens=max_tokens, purpose=purpose,
                                     model=use_model, system=system)
        if self._provider == "gemini":
            return self._call_gemini(prompt, max_tokens=max_tokens, purpose=purpose,
                                     model=use_model, system=system)

        try:
            import anthropic  # noqa: PLC0415  지연 임포트 (패키지 선택)
        except ImportError:
            self._write_log(ts=time.time(), purpose=purpose, model=use_model,
                            ok=False, error_type="ImportError",
                            input_tokens=0, output_tokens=0,
                            latency_ms=0.0, retries=0)
            return {"text": "", "input_tokens": 0, "output_tokens": 0,
                    "latency_ms": 0.0, "model": use_model,
                    "ok": False, "error_type": "ImportError"}
        ant = anthropic.Anthropic(api_key=self._key, timeout=self._timeout)
        kw: dict = {
            "model": use_model,
            "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }
        if system:
            kw["system"] = system

        last_exc: Exception | None = None
        retries = 0
        t0 = time.monotonic()

        for attempt in range(self._max_retries + 1):
            try:
                resp = ant.messages.create(**kw)
                latency_ms = (time.monotonic() - t0) * 1000
                text = "".join(getattr(b, "text", "") for b in resp.content)
                in_tok = getattr(getattr(resp, "usage", None), "input_tokens", 0) or 0
                out_tok = getattr(getattr(resp, "usage", None), "output_tokens", 0) or 0
                self._write_log(ts=time.time(), purpose=purpose, model=use_model,
                                ok=True, error_type="",
                                input_tokens=in_tok, output_tokens=out_tok,
                                latency_ms=round(latency_ms, 1), retries=retries)
                return {"text": text, "input_tokens": in_tok, "output_tokens": out_tok,
                        "latency_ms": round(latency_ms, 1), "model": use_model,
                        "ok": True, "error_type": ""}
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                if not _retry_on(exc) or attempt >= self._max_retries:
                    break
                retries += 1
                _sleep = _RETRY_SLEEP[min(attempt, len(_RETRY_SLEEP) - 1)]
                time.sleep(_sleep)

        latency_ms = (time.monotonic() - t0) * 1000
        err_type = type(last_exc).__name__ if last_exc else "unknown"
        self._write_log(ts=time.time(), purpose=purpose, model=use_model,
                        ok=False, error_type=err_type,
                        input_tokens=0, output_tokens=0,
                        latency_ms=round(latency_ms, 1), retries=retries)
        return {"text": "", "input_tokens": 0, "output_tokens": 0,
                "latency_ms": round(latency_ms, 1), "model": use_model,
                "ok": False, "error_type": err_type}

    def _call_cursor(self, prompt: str, *, max_tokens: int, purpose: str,
                     model: str, system: str | None) -> dict:
        """공식 Cursor SDK 로컬 에이전트. 도구 없이 텍스트만 받는다."""
        try:
            from cursor_sdk import Agent, AgentOptions, LocalAgentOptions  # noqa: PLC0415
        except ImportError:
            self._write_log(ts=time.time(), purpose=purpose, model=model,
                            ok=False, error_type="ImportError",
                            input_tokens=0, output_tokens=0,
                            latency_ms=0.0, retries=0)
            return {"text": "", "input_tokens": 0, "output_tokens": 0,
                    "latency_ms": 0.0, "model": model,
                    "ok": False, "error_type": "ImportError"}

        instruction = (
            "You are a JSON/text responder for a lab detector. "
            "Do not inspect files, run commands, or edit anything. "
            "Reply with the answer only.\n"
        )
        if system:
            instruction += system.strip() + "\n"
        instruction += prompt
        if max_tokens:
            instruction += f"\nKeep the reply under {max_tokens} tokens."

        last_exc: Exception | None = None
        retries = 0
        t0 = time.monotonic()
        for attempt in range(self._max_retries + 1):
            try:
                result = _cursor_prompt(
                    instruction, api_key=self._key, model=model,
                    timeout=self._timeout, Agent=Agent,
                    AgentOptions=AgentOptions,
                    LocalAgentOptions=LocalAgentOptions)
                latency_ms = (time.monotonic() - t0) * 1000
                status = getattr(result, "status", "")
                text = (getattr(result, "result", None) or "").strip()
                if status and status != "finished":
                    raise RuntimeError(f"cursor_status_{status}")
                if not text:
                    raise RuntimeError("cursor_empty")
                usage = getattr(result, "usage", None)
                in_tok = getattr(usage, "input_tokens", 0) or 0
                out_tok = getattr(usage, "output_tokens", 0) or 0
                self._write_log(ts=time.time(), purpose=purpose, model=model,
                                ok=True, error_type="",
                                input_tokens=in_tok, output_tokens=out_tok,
                                latency_ms=round(latency_ms, 1), retries=retries)
                return {"text": text, "input_tokens": in_tok, "output_tokens": out_tok,
                        "latency_ms": round(latency_ms, 1), "model": model,
                        "ok": True, "error_type": ""}
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                if not _retry_on(exc) or attempt >= self._max_retries:
                    break
                retries += 1
                time.sleep(_RETRY_SLEEP[min(attempt, len(_RETRY_SLEEP) - 1)])

        latency_ms = (time.monotonic() - t0) * 1000
        err_type = type(last_exc).__name__ if last_exc else "unknown"
        self._write_log(ts=time.time(), purpose=purpose, model=model,
                        ok=False, error_type=err_type,
                        input_tokens=0, output_tokens=0,
                        latency_ms=round(latency_ms, 1), retries=retries)
        return {"text": "", "input_tokens": 0, "output_tokens": 0,
                "latency_ms": round(latency_ms, 1), "model": model,
                "ok": False, "error_type": err_type}

    def _call_gemini(self, prompt: str, *, max_tokens: int, purpose: str,
                     model: str, system: str | None) -> dict:
        """Google AI Studio Gemini generateContent REST. 키는 헤더로만 보낸다."""
        if not _GEMINI_MODEL_RE.match(model or ""):
            self._write_log(ts=time.time(), purpose=purpose, model=model,
                            ok=False, error_type="BadRequestError",
                            input_tokens=0, output_tokens=0,
                            latency_ms=0.0, retries=0)
            return {"text": "", "input_tokens": 0, "output_tokens": 0,
                    "latency_ms": 0.0, "model": model,
                    "ok": False, "error_type": "BadRequestError"}

        body: dict = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {
                "maxOutputTokens": max_tokens,
                "responseMimeType": "application/json",
            },
        }
        if system:
            body["systemInstruction"] = {"parts": [{"text": system}]}
        payload = json.dumps(body).encode("utf-8")
        url = _GEMINI_URL.format(model=model)

        last_exc: Exception | None = None
        retries = 0
        t0 = time.monotonic()
        for attempt in range(self._max_retries + 1):
            try:
                req = urllib.request.Request(
                    url, data=payload, method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "x-goog-api-key": self._key,
                    },
                )
                with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                    raw = json.loads(resp.read().decode("utf-8"))
                latency_ms = (time.monotonic() - t0) * 1000
                text = _gemini_text(raw)
                if not text:
                    raise RuntimeError("gemini_empty")
                usage = raw.get("usageMetadata") or {}
                in_tok = int(usage.get("promptTokenCount") or 0)
                out_tok = int(usage.get("candidatesTokenCount") or 0)
                self._write_log(ts=time.time(), purpose=purpose, model=model,
                                ok=True, error_type="",
                                input_tokens=in_tok, output_tokens=out_tok,
                                latency_ms=round(latency_ms, 1), retries=retries)
                return {"text": text, "input_tokens": in_tok, "output_tokens": out_tok,
                        "latency_ms": round(latency_ms, 1), "model": model,
                        "ok": True, "error_type": ""}
            except urllib.error.HTTPError as exc:
                last_exc = _GeminiHttpError(int(exc.code or 0))
                try:
                    exc.close()
                except Exception:  # noqa: BLE001
                    pass
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
            if last_exc is None or not _retry_on(last_exc) or attempt >= self._max_retries:
                break
            retries += 1
            time.sleep(_RETRY_SLEEP[min(attempt, len(_RETRY_SLEEP) - 1)])

        latency_ms = (time.monotonic() - t0) * 1000
        err_type = type(last_exc).__name__ if last_exc else "unknown"
        if isinstance(last_exc, _GeminiHttpError):      # 속도 제한(429)과 서버 오류를 구분해 남김
            err_type = f"GeminiHttp{last_exc.status_code}"
        self._write_log(ts=time.time(), purpose=purpose, model=model,
                        ok=False, error_type=err_type,
                        input_tokens=0, output_tokens=0,
                        latency_ms=round(latency_ms, 1), retries=retries)
        return {"text": "", "input_tokens": 0, "output_tokens": 0,
                "latency_ms": round(latency_ms, 1), "model": model,
                "ok": False, "error_type": err_type}

    def _write_log(self, *, ts: float, purpose: str, model: str,
                   ok: bool, error_type: str,
                   input_tokens: int, output_tokens: int,
                   latency_ms: float, retries: int) -> None:
        """calls.jsonl에 한 줄 추가. 프롬프트·응답 본문·키는 남기지 않는다."""
        self._log_dir.mkdir(parents=True, exist_ok=True)
        record = {
            "ts": ts,
            "purpose": purpose,
            "model": model,
            "ok": ok,
            "error_type": error_type or None,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "latency_ms": latency_ms,
            "retries": retries,
        }
        with _LOG_LOCK, open(self._log_dir / _LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
