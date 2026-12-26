"""경보 분석가 (LLM): 경보 한 건 → 설명·근거·신뢰도·대응 권고.

원칙
- **LLM(Claude API)이 기본이다.** 키가 없거나 호출·검증이 실패한 경보만 규칙 기반 템플릿으로 대신하고,
  어느 쪽이 만들었는지 `source`("llm" / "template")에 남긴다. `--no-llm`이면 API를 아예 부르지 않는다.
- **권고만 한다.** 차단 여부는 정하지 않는다(승인 모드). SDN과 연결되어 있지 않다.
- **보내는 정보를 줄인다.** API에는 공격 종류·탐지기·점수·공격자 MAC/IP/포트·근거 특징만 보낸다.
  경보 ID·요약·시각·실험 경로·피해자 정보는 보내지 않는다.
- **지어낸 사실은 버린다.** 응답에 입력에 없는 MAC·IP가 나오면 그 응답을 쓰지 않는다.
- **정상 인프라 경고.** 공격자로 지목된 MAC이 게이트웨이·DHCP 서버면, 응답이 무엇이든
  "오탐 가능, 차단 금지"로 권고를 덮어쓴다(AI가 정상 DHCP 서버를 가짜 서버로 오탐한 적이 있음).

키: Claude는 `ANTHROPIC_API_KEY` 또는 `~/.anthropic_key`.
Gemini는 `GEMINI_API_KEY`/`GOOGLE_API_KEY` 또는 `~/.gemini_key`.
Cursor는 `CURSOR_API_KEY` 또는 `~/.cursor_key`. `LLM_PROVIDER=gemini`이면 Gemini를 쓴다.
키가 여러 개 있으면 기본은 Claude, 다음 Gemini, 그다음 Cursor다.
키는 저장소에 두지 않고 출력하지 않는다.

사용:
    python3 llm/analyst.py data/runs/<run_id>                 # LLM (키 없으면 템플릿 + 안내)
    python3 llm/analyst.py --alerts llm/samples.jsonl         # 샘플 경보 7건 (공격 6종 + AI 오탐 1건)
    python3 llm/analyst.py data/runs/<run_id> --no-llm        # 템플릿만
    python3 llm/analyst.py data/runs/<run_id> --out report.md
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import read  # noqa: E402
from env.hosts import HOSTS  # noqa: E402

DEFAULT_MODEL = "claude-haiku-5-5"
LAST_ERROR: str | None = None   # 마지막 호출 실패의 예외 종류(메시지·키는 담지 않음)
TIMEOUT_SEC = 10.0
MAX_TEXT = 400
CONFIDENCE = ("높음", "중간", "낮음")
INFRA = {h.mac.lower(): h for h in HOSTS if h.role in ("gateway", "dhcp_server")}

# ── 템플릿 ────────────────────────────────────────────────────

_TEMPLATES = {
    "arp_spoof": ("다른 호스트의 IP를 자기 MAC으로 알리는 ARP 응답을 보냄(ARP 스푸핑). "
                  "피해 호스트의 ARP 표가 오염되면 통신이 공격자를 거친다.",
                  "공격자 MAC·포트를 차단하고, 피해 호스트의 ARP 표를 확인한다."),
    "dhcp_rogue": ("등록되지 않은 호스트가 DHCP OFFER/ACK를 보냄(가짜 DHCP 서버). "
                   "클라이언트가 잘못된 게이트웨이·DNS를 받을 수 있다.",
                   "해당 MAC·포트를 차단하고, 이미 임대를 받은 클라이언트의 설정을 확인한다."),
    "dhcp_starve": ("가짜 chaddr의 DHCP DISCOVER가 짧은 시간에 몰림(DHCP 주소 고갈). "
                    "정상 클라이언트가 주소를 받지 못하게 될 수 있다.",
                    "경보가 가리키는 포트에서 들어오는 트래픽을 차단하고, DHCP 풀 사용량을 확인한다."),
    "mac_flood": ("한 포트에서 새 출발지 MAC이 급증함(MAC 플러딩). "
                  "스위치 학습 표가 차면 트래픽이 모든 포트로 새어 나갈 수 있다.",
                  "경보가 가리키는 포트를 차단하고, 스위치 MAC 표 사용량을 확인한다."),
    "port_scan": ("한 호스트가 짧은 시간에 많은 목적지 포트로 SYN을 보냄(포트 스캔). "
                  "공격 전 정찰 단계일 수 있다.",
                  "공격자 MAC·포트를 차단하고, 스캔 대상 호스트의 열린 서비스를 점검한다."),
    "syn_flood": ("한 호스트가 적은 포트로 SYN을 대량 전송함(SYN 플러딩). "
                  "대상 서비스의 연결 큐를 소진시킬 수 있다.",
                  "공격자 MAC·포트를 차단하고, 대상 서비스의 연결 상태를 확인한다."),
    "dns_spoof": ("정상 DNS 서버가 아닌 호스트가 DNS 응답을 보냄(DNS 스푸핑).",
                  "해당 MAC·포트를 차단하고, 클라이언트의 DNS 캐시를 비운다."),
    "http_flood": ("한 호스트가 웹 서버에 HTTP 요청을 대량으로 보냄(HTTP 플러드). "
                   "서버의 처리 자원을 소진시킬 수 있다.",
                   "공격자 MAC·포트를 차단하고, 웹 서버의 응답 상태를 확인한다."),
}
_UNKNOWN = ("알려진 유형에 맞는 설명이 없는 경보.", "원본 경보와 근거를 사람이 확인한다.")

_EVIDENCE_LABEL = {
    "arp_ip_conflicts": "다른 호스트가 쓰는 IP를 주장한 횟수",
    "arp_rep_unsolicited": "요청 없는 ARP 응답 수",
    "dhcp_offer": "DHCP OFFER 수", "dhcp_ack": "DHCP ACK 수",
    "dhcp_discover": "DHCP DISCOVER 수", "dhcp_chaddrs": "서로 다른 chaddr 수",
    "new_src_macs": "새 출발지 MAC 수", "src_macs": "출발지 MAC 수",
    "dst_ports": "목적지 포트 수", "tcp_syn": "SYN 수", "dst_ips": "목적지 IP 수",
    "dns_resp": "DNS 응답 수", "http_req": "HTTP 요청 수",
}


def _clip(text, n: int = MAX_TEXT) -> str:
    text = re.sub(r"\s+", " ", str(text)).strip()
    return text if len(text) <= n else text[: n - 1] + "…"


def _where(alert: dict) -> str:
    a = alert.get("attacker") or {}
    parts = []
    if a.get("mac"):
        parts.append(f"MAC {a['mac']}")
    if a.get("ip"):
        parts.append(f"IP {a['ip']}")
    if a.get("port") is not None:
        parts.append(f"포트 {a['port']}")
    return ", ".join(parts) or "특정되지 않음(구간 경보)"


def _evidence_points(alert: dict) -> list[str]:
    ev = alert.get("evidence") or {}
    pts = [f"{_EVIDENCE_LABEL[k]} {ev[k]}" for k in _EVIDENCE_LABEL
           if isinstance(ev.get(k), (int, float)) and ev[k] > 0]
    for f in (ev.get("top_features") or [])[:3]:          # AI 경보: 영향 큰 특징
        if isinstance(f, dict) and "feature" in f:
            pts.append(f"AI 근거 특징 {f['feature']}={f.get('value')}")
    return pts[:4]


def _confidence(alert: dict) -> str:
    s = alert.get("score")
    if not isinstance(s, (int, float)):
        return "중간"
    return "높음" if s >= 0.9 else "중간" if s >= 0.6 else "낮음"


def infra_of(alert: dict):
    mac = ((alert.get("attacker") or {}).get("mac") or "").lower()
    return INFRA.get(mac)


def warnings_for(alert: dict, block: dict | None = None) -> list[str]:
    """어떤 분석 경로든 붙는 경고. block은 이 경보로 설치된 차단 action(없으면 None)."""
    out = []
    atk = alert.get("attacker") or {}
    h = infra_of(alert)
    if h:
        out.append(f"공격자로 지목된 {atk.get('mac')}는 정상 인프라({h.name}, {h.role})다. "
                   "오탐 가능성이 높으니 차단하지 말 것.")
    if block:
        port = (block.get("target") or {}).get("port")
        out.append(f"이미 차단되어 있다(포트 {port}). 경보에 포트가 없으면 컨트롤러가 입구 포트를 확인해 막는다."
                   if not atk.get("mac") and atk.get("port") is None
                   else f"이미 차단되어 있다(포트 {port}).")
    elif not atk.get("mac") and atk.get("port") is None:
        out.append("공격자 MAC·포트가 없어 이 경보만으로는 차단 대상을 정할 수 없다.")
    if alert.get("detector") == "ai":
        out.append("AI 경보는 같은 입력에서 규칙 경보와 다를 수 있다. 규칙 경보와 대조해 볼 것.")
    return out


_INFRA_RECOMMENDATION = ("차단하지 말고, 탐지기가 정상 인프라를 잘못 지목한 것인지 확인한다. "
                         "같은 시각 규칙 경보가 있는지와 근거 특징을 대조한다.")


def _apply_infra_guard(alert: dict, result: dict) -> dict:
    """정상 인프라가 지목되면 설명·권고를 안전한 문구로 바꾼다(LLM이 차단을 권해도 덮어씀)."""
    h = infra_of(alert)
    if not h:
        return result
    return {**result,
            "summary": f"{_where(alert)}가 '{alert.get('attack')}'로 지목됐다. 이 장치는 정상 인프라"
                       f"({h.name}, {h.role})라서 공격이 아닐 가능성이 높다.",
            "recommendation": _INFRA_RECOMMENDATION}


def template_analysis(alert: dict, block: dict | None = None) -> dict:
    what, rec = _TEMPLATES.get(alert.get("attack"), _UNKNOWN)
    return _apply_infra_guard(alert, {
        "alert_id": alert.get("alert_id"), "attack": alert.get("attack"),
        "mode": "approval", "source": "template",
        "summary": f"{_where(alert)}에서 {what}",
        "evidence_points": _evidence_points(alert),
        "confidence": _confidence(alert),
        "recommendation": rec,
        "warnings": warnings_for(alert, block),
    })


# ── LLM ───────────────────────────────────────────────────────

_SYSTEM = (
    "당신은 네트워크 보안 분석가다. 경보 한 건(JSON)을 받아 한국어로 설명한다.\n"
    "규칙: 입력에 없는 사실을 만들지 말 것. 차단 여부를 결정하지 말고 권고만 쓸 것.\n"
    '아래 JSON만 출력(코드블록·설명 금지): {"summary": str, "evidence_points": [str, ...최대 4개], '
    '"confidence": "높음|중간|낮음", "recommendation": str}\n'
    "context가 있으면: series는 경보 근거 창 앞뒤 값(t=근거 창 기준 상대 초), baseline은 평소 수준(중앙값), "
    "lan은 그 시점 LAN 전체, related는 근처 다른 경보, blocked는 이미 차단된 상태다. "
    "평소보다 얼마나 튀었는지로 오탐 가능성을 판단할 것."
)


def build_prompt(alert: dict, context: dict | None = None) -> str:
    """API로 나가는 내용. 필요한 필드만 뽑는다.
    context: capture/llm_context.py가 만든 입력(같은 필드 + context, 용량·익명화 처리됨). 있으면 그대로 보낸다."""
    if context is not None:
        return json.dumps(context, ensure_ascii=False)
    a = alert.get("attacker") or {}
    ev = dict(alert.get("evidence") or {})
    if isinstance(ev.get("top_features"), list):
        ev["top_features"] = ev["top_features"][:4]
    slim = {
        "attack": alert.get("attack"), "detector": alert.get("detector"),
        "score": alert.get("score"), "win": alert.get("win"),
        "attacker": {k: a.get(k) for k in ("mac", "ip", "port")},
        "evidence": ev,
    }
    return json.dumps(slim, ensure_ascii=False)


def parse_llm_json(text: str) -> dict | None:
    """모델 응답 → 검증된 필드 dict. 형식이 어긋나면 None(템플릿으로 대체)."""
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return None
    try:
        d = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    pts = d.get("evidence_points")
    if (not isinstance(d.get("summary"), str) or not isinstance(d.get("recommendation"), str)
            or d.get("confidence") not in CONFIDENCE
            or not isinstance(pts, list) or not all(isinstance(p, str) for p in pts)
            or not d["summary"].strip() or not d["recommendation"].strip()):
        return None
    return {"summary": _clip(d["summary"]), "recommendation": _clip(d["recommendation"]),
            "confidence": d["confidence"], "evidence_points": [_clip(p, 120) for p in pts[:4]]}


def _read_key(env_name: str, file_env: str, default_file: Path) -> str | None:
    key = os.environ.get(env_name, "").strip()
    if key:
        return key
    path = Path(os.environ.get(file_env) or default_file)
    try:
        return path.read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def read_api_key() -> str | None:
    """Claude 키. 환경 변수 → 키 파일 순. 값은 어디에도 출력하지 않는다."""
    return _read_key("ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY_FILE",
                     Path.home() / ".anthropic_key")


def read_cursor_key() -> str | None:
    """Cursor 키. 환경 변수 → 키 파일 순. 값은 어디에도 출력하지 않는다."""
    return _read_key("CURSOR_API_KEY", "CURSOR_API_KEY_FILE",
                     Path.home() / ".cursor_key")


def read_gemini_key() -> str | None:
    """Gemini 키. GEMINI_API_KEY → GOOGLE_API_KEY → 키 파일. 값은 출력하지 않는다."""
    key = _read_key("GEMINI_API_KEY", "GEMINI_API_KEY_FILE",
                    Path.home() / ".gemini_key")
    if key:
        return key
    google = os.environ.get("GOOGLE_API_KEY", "").strip()
    return google or None


def active_provider() -> str | None:
    """실제로 쓸 제공자. 키가 없으면 None."""
    want = os.environ.get("LLM_PROVIDER", "auto").strip().lower() or "auto"
    if want == "anthropic":
        return "anthropic" if read_api_key() else None
    if want == "gemini":
        return "gemini" if read_gemini_key() else None
    if want == "cursor":
        return "cursor" if read_cursor_key() else None
    if read_api_key():
        return "anthropic"
    if read_gemini_key():
        return "gemini"
    if read_cursor_key():
        return "cursor"
    return None


def default_model() -> str:
    if os.environ.get("LLM_MODEL", "").strip():
        return os.environ["LLM_MODEL"].strip()
    provider = active_provider()
    if provider == "cursor":
        return "composer-2.5"
    if provider == "gemini":
        return "gemini-3.5-flash-lite"
    return DEFAULT_MODEL


def make_client():
    """LlmClient(llm/client.py). 키나 SDK가 없으면 None."""
    provider = active_provider()
    if provider is None:
        return None
    try:
        from llm.client import LlmClient  # noqa: PLC0415
    except ImportError:
        return None
    if provider == "anthropic":
        try:
            import anthropic  # noqa: PLC0415 F401
        except ImportError:
            return None
        return LlmClient(read_api_key(), provider="anthropic")
    if provider == "gemini":
        return LlmClient(read_gemini_key(), provider="gemini")
    try:
        import cursor_sdk  # noqa: PLC0415 F401
    except ImportError:
        return None
    return LlmClient(read_cursor_key(), provider="cursor")


# 는 한글도 단어 문자로 봐서 "…:99가"처럼 한글이 붙으면 매치가 안 된다 -> ASCII 기준 lookaround
_MAC_RE = re.compile(r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}(?![0-9a-fA-F:])")
_IP_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")


def invented_ids(alert: dict, got: dict, context: dict | None = None) -> set[str]:
    """응답에 나왔지만 입력(보낸 프롬프트)에는 없는 MAC·IP."""
    given = build_prompt(alert, context).lower()
    text = " ".join([got["summary"], got["recommendation"], *got["evidence_points"]]).lower()
    found = set(_MAC_RE.findall(text)) | set(_IP_RE.findall(text))
    return {x for x in found if x not in given}


def analyze(alert: dict, client=None, model: str | None = None, block: dict | None = None,
            context: dict | None = None) -> dict:
    """경보 한 건 분석. client가 None이면 템플릿. 호출이 실패해도 예외 없이 템플릿을 돌려준다."""
    base = template_analysis(alert, block)
    if client is None:
        return base
    try:
        resp = client.messages.create(
            model=model or default_model(), max_tokens=500,
            system=_SYSTEM, messages=[{"role": "user", "content": build_prompt(alert, context)}])
        text = "".join(getattr(b, "text", "") for b in resp.content)
        got = parse_llm_json(text)
    except Exception as exc:  # noqa: BLE001  네트워크·인증·형식 오류 모두 템플릿으로
        global LAST_ERROR
        LAST_ERROR = getattr(exc, "error_type", None) or type(exc).__name__
        got = None
    if got is None or invented_ids(alert, got, context):
        return base
    return _apply_infra_guard(alert, {**base, **got, "source": "llm"})


# ── 실험 폴더 ─────────────────────────────────────────────────

def find_block(alert_id: str | None, actions: list[dict]) -> dict | None:
    """이 경보로 설치된 차단 action. 없으면 None."""
    return next((a for a in actions if a.get("action") == "block" and a.get("ok")
                 and a.get("alert_id") == alert_id), None)


def load_alerts(run_dir: Path) -> list[dict]:
    out = []
    for name in ("alerts_rule.jsonl", "alerts_ai.jsonl"):
        f = run_dir / name
        if f.exists():
            out += list(read(f))
    return sorted(out, key=lambda a: a["ts"])


def render(items: list[dict], title: str, model: str | None = None) -> str:
    n_llm = sum(r["source"] == "llm" for r in items)
    lines = [f"# {title}", "",
             f"작성: LLM {n_llm}건 / 템플릿 {len(items) - n_llm}건" + (f" (모델 {model})" if n_llm and model else ""), "",
             "권고만 제공한다(승인 모드). 차단은 사람이 정하며 SDN과 연결되어 있지 않다.", ""]
    for i, r in enumerate(items, 1):
        lines += [f"## {i}. {r['attack']} ({r['alert_id']}) — 신뢰도 {r['confidence']}, 작성 {r['source']}", "",
                  r["summary"], ""]
        if r["evidence_points"]:
            lines += ["근거:"] + [f"- {p}" for p in r["evidence_points"]] + [""]
        lines += [f"권고: {r['recommendation']}", ""]
        if r["warnings"]:
            lines += ["주의:"] + [f"- {w}" for w in r["warnings"]] + [""]
    return "\n".join(lines)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="경보 분석가 (LLM, 시연용)")
    p.add_argument("run_dirs", nargs="*", help="실험 폴더들 (--alerts를 쓰면 생략)")
    p.add_argument("--alerts", help="경보·action이 든 JSONL (예: llm/samples.jsonl)")
    p.add_argument("--no-llm", action="store_true", help="API를 부르지 않고 템플릿만")
    p.add_argument("--first", action="store_true", help="실험마다 첫 경보만")
    p.add_argument("--attack", help="이 공격 종류의 경보만")
    p.add_argument("--detector", choices=("rule", "ai", "hybrid"), help="이 탐지기의 경보만")
    p.add_argument("--context", action="store_true",
                   help="실험 폴더 경보에 앞뒤 특징 컨텍스트를 붙여 보냄 (capture/llm_context.py, P2)")
    p.add_argument("--out")
    a = p.parse_args()
    client = None if a.no_llm else make_client()
    if not a.no_llm and client is None:
        print("[llm] API 키(ANTHROPIC_API_KEY/~/.anthropic_key, "
              "GEMINI_API_KEY/~/.gemini_key 또는 "
              "CURSOR_API_KEY/~/.cursor_key)나 SDK가 없어 템플릿으로 만듭니다",
              file=sys.stderr)
    if not a.run_dirs and not a.alerts:
        p.error("실험 폴더나 --alerts 파일을 주세요")
    items = []
    if a.alerts:
        recs = list(read(Path(a.alerts)))
        actions = [r for r in recs if r["type"] == "action"]
        for al in (r for r in recs if r["type"] == "alert"):
            items.append(analyze(al, client, block=find_block(al.get("alert_id"), actions)))
    for d in map(Path, a.run_dirs):
        alerts = [x for x in load_alerts(d)
                  if (not a.attack or x["attack"] == a.attack)
                  and (not a.detector or x["detector"] == a.detector)]
        actions = list(read(d / "actions.jsonl")) if (d / "actions.jsonl").exists() else []
        run = None
        if a.context:
            from capture.llm_context import Run  # noqa: PLC0415
            run = Run(d)
        for al in (alerts[:1] if a.first else alerts):
            items.append(analyze(al, client, block=find_block(al.get("alert_id"), actions),
                                 context=run.context(al) if run else None))
    n_llm = sum(r["source"] == "llm" for r in items)
    print(f"[llm] {len(items)}건 중 LLM 작성 {n_llm}건, 템플릿 {len(items) - n_llm}건", file=sys.stderr)
    if client is not None and items and n_llm == 0:
        # 키는 있는데 호출이 전부 실패. 템플릿 결과로 기존(실제 LLM) 결과 파일을 덮어쓰지 않는다.
        print(f"[llm] 호출이 전부 실패했습니다 (마지막 오류: {LAST_ERROR or '응답 검증 실패'}). "
              "키·네트워크·모델 이름(LLM_MODEL)을 확인하세요. 결과 파일은 쓰지 않았습니다.", file=sys.stderr)
        return 3
    model = default_model()
    text = render(items, "경보 분석", model)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        print(f"[llm] {len(items)}건 → {a.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
