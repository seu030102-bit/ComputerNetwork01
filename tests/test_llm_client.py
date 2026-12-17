"""llm/client.py 단위 테스트 (API·네트워크 불필요: 가짜 anthropic 사용)."""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace, ModuleType
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# ── 가짜 anthropic 패키지 ────────────────────────────────────────
_fake_ant = ModuleType("anthropic")
_fake_ant.TimeoutError = type("TimeoutError", (Exception,), {})            # 재시도 O
_fake_ant.RateLimitError = type("RateLimitError", (Exception,),            # 429: 재시도 O
                                {"status_code": 429})
_fake_ant.InternalServerError = type("InternalServerError", (Exception,),  # 503: 재시도 O
                                     {"status_code": 503})
_fake_ant.AuthenticationError = type("AuthenticationError", (Exception,),  # 401: 재시도 X
                                     {"status_code": 401})
_fake_ant.BadRequestError = type("BadRequestError", (Exception,),          # 400: 재시도 X
                                 {"status_code": 400})

# sys.modules에 등록해 'import anthropic'이 가짜 모듈을 쓰게 한다
sys.modules.setdefault("anthropic", _fake_ant)

from llm.client import LlmClient, _retry_on  # noqa: E402


def _resp(text="ok", in_tok=5, out_tok=10):
    return SimpleNamespace(
        content=[SimpleNamespace(text=text)],
        usage=SimpleNamespace(input_tokens=in_tok, output_tokens=out_tok),
    )


def _make_client(responses, tmpdir, *, max_retries=2, max_calls=50):
    """각 call()마다 responses 목록을 순서대로 반환/raise하는 LlmClient."""
    idx = [0]

    def _create(**kw):
        r = responses[idx[0] % len(responses)]
        idx[0] += 1
        if isinstance(r, BaseException):
            raise r
        return _resp(r)

    fake_instance = mock.MagicMock()
    fake_instance.messages.create.side_effect = _create
    _fake_ant.Anthropic = mock.MagicMock(return_value=fake_instance)

    c = LlmClient("sk-test", _log_dir=Path(tmpdir))
    c._max_retries = max_retries
    c._max_calls = max_calls
    return c, fake_instance.messages.create


class TestRetryOn(unittest.TestCase):
    def test_timeout_retried(self):
        self.assertTrue(_retry_on(_fake_ant.TimeoutError()))

    def test_429_retried(self):
        self.assertTrue(_retry_on(_fake_ant.RateLimitError()))

    def test_5xx_retried(self):
        self.assertTrue(_retry_on(_fake_ant.InternalServerError()))

    def test_auth_not_retried(self):
        self.assertFalse(_retry_on(_fake_ant.AuthenticationError()))

    def test_400_not_retried(self):
        self.assertFalse(_retry_on(_fake_ant.BadRequestError()))


class TestCall(unittest.TestCase):
    def test_success_returns_text(self):
        with tempfile.TemporaryDirectory() as t:
            c, mk = _make_client(["hello"], t)
            with mock.patch("time.sleep"):
                r = c.call("prompt", max_tokens=100, purpose="test")
            self.assertTrue(r["ok"])
            self.assertEqual(r["text"], "hello")
            self.assertEqual(mk.call_count, 1)

    def test_timeout_retried_twice(self):
        with tempfile.TemporaryDirectory() as t:
            c, mk = _make_client(
                [_fake_ant.TimeoutError(), _fake_ant.TimeoutError(), "ok"], t,
                max_retries=2)
            with mock.patch("time.sleep"):
                r = c.call("p", max_tokens=100, purpose="test")
            self.assertTrue(r["ok"])
            self.assertEqual(mk.call_count, 3)

    def test_auth_error_not_retried(self):
        with tempfile.TemporaryDirectory() as t:
            c, mk = _make_client([_fake_ant.AuthenticationError()], t, max_retries=2)
            with mock.patch("time.sleep"):
                r = c.call("p", max_tokens=100, purpose="test")
            self.assertFalse(r["ok"])
            self.assertEqual(mk.call_count, 1)  # 재시도 없이 1회만

    def test_all_retries_exhausted_returns_ok_false(self):
        exc = _fake_ant.TimeoutError()
        with tempfile.TemporaryDirectory() as t:
            c, mk = _make_client([exc, exc, exc], t, max_retries=2)
            with mock.patch("time.sleep"):
                r = c.call("p", max_tokens=100, purpose="test")
            self.assertFalse(r["ok"])
            self.assertEqual(r["error_type"], "TimeoutError")
            self.assertEqual(mk.call_count, 3)  # 초기 1회 + 재시도 2회

    def test_cap_stops_calls(self):
        with tempfile.TemporaryDirectory() as t:
            c, mk = _make_client(["ok"], t, max_calls=2)
            with mock.patch("time.sleep"):
                c.call("p1", max_tokens=100, purpose="test")
                c.call("p2", max_tokens=100, purpose="test")
                r = c.call("p3", max_tokens=100, purpose="test")
            self.assertFalse(r["ok"])
            self.assertEqual(r["error_type"], "cap")
            self.assertEqual(mk.call_count, 2)  # p3는 API 호출 안 함

    def test_cap_logged(self):
        with tempfile.TemporaryDirectory() as t:
            c, _ = _make_client(["ok"], t, max_calls=1)
            with mock.patch("time.sleep"):
                c.call("p1", max_tokens=100, purpose="test")  # 성공
                c.call("p2", max_tokens=100, purpose="test")  # cap
            log = (Path(t) / "calls.jsonl").read_text(encoding="utf-8").splitlines()
            entries = [json.loads(l) for l in log if l.strip()]
            self.assertEqual(len(entries), 2)
            self.assertTrue(entries[0]["ok"])
            self.assertFalse(entries[1]["ok"])
            self.assertEqual(entries[1]["error_type"], "cap")

    def test_cap_shared_across_clients(self):
        with tempfile.TemporaryDirectory() as t:
            c1, mk1 = _make_client(["ok1"], t, max_calls=2)
            c2, mk2 = _make_client(["ok2"], t, max_calls=2)
            with mock.patch("time.sleep"):
                r1 = c1.call("p1", max_tokens=100, purpose="test")
                r2 = c2.call("p2", max_tokens=100, purpose="test")
                r3 = c1.call("p3", max_tokens=100, purpose="test")
            self.assertTrue(r1["ok"])
            self.assertTrue(r2["ok"])
            self.assertFalse(r3["ok"])
            self.assertEqual(r3["error_type"], "cap")
            self.assertEqual(mk1.call_count + mk2.call_count, 2)

    def test_keyboard_interrupt_propagates(self):
        with tempfile.TemporaryDirectory() as t:
            c, _ = _make_client([KeyboardInterrupt()], t)
            with self.assertRaises(KeyboardInterrupt):
                c.call("p", max_tokens=100, purpose="test")

    def test_missing_package_logged(self):
        with tempfile.TemporaryDirectory() as t:
            c, _ = _make_client([], t)
            with mock.patch.dict(sys.modules, {"anthropic": None}):
                r = c.call("p", max_tokens=100, purpose="test")
            self.assertFalse(r["ok"])
            self.assertEqual(r["error_type"], "ImportError")
            entry = json.loads(
                (Path(t) / "calls.jsonl").read_text(encoding="utf-8").strip())
            self.assertFalse(entry["ok"])
            self.assertEqual(entry["error_type"], "ImportError")


class TestLog(unittest.TestCase):
    def test_log_created(self):
        with tempfile.TemporaryDirectory() as t:
            c, _ = _make_client(["hello"], t)
            with mock.patch("time.sleep"):
                c.call("prompt", max_tokens=100, purpose="p_test")
            log = Path(t) / "calls.jsonl"
            self.assertTrue(log.exists())
            entry = json.loads(log.read_text(encoding="utf-8").strip())
            self.assertEqual(entry["purpose"], "p_test")
            self.assertTrue(entry["ok"])

    def test_log_has_required_fields(self):
        with tempfile.TemporaryDirectory() as t:
            c, _ = _make_client(["hi"], t)
            with mock.patch("time.sleep"):
                c.call("p", max_tokens=50, purpose="x")
            entry = json.loads((Path(t) / "calls.jsonl").read_text(encoding="utf-8").strip())
            for field in ("ts", "purpose", "model", "ok", "error_type",
                          "input_tokens", "output_tokens", "latency_ms", "retries"):
                self.assertIn(field, entry, field)

    def test_log_no_key_no_prompt_no_response(self):
        with tempfile.TemporaryDirectory() as t:
            c, _ = _make_client(["secret_response"], t)
            with mock.patch("time.sleep"):
                c.call("secret_prompt", max_tokens=50, purpose="test")
            raw = (Path(t) / "calls.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("secret_response", raw)
            self.assertNotIn("secret_prompt", raw)
            self.assertNotIn("sk-test", raw)

    def test_log_failed_call(self):
        with tempfile.TemporaryDirectory() as t:
            c, _ = _make_client([_fake_ant.TimeoutError()], t, max_retries=0)
            with mock.patch("time.sleep"):
                c.call("p", max_tokens=50, purpose="x")
            entry = json.loads((Path(t) / "calls.jsonl").read_text(encoding="utf-8").strip())
            self.assertFalse(entry["ok"])
            self.assertEqual(entry["error_type"], "TimeoutError")


class TestMessagesShim(unittest.TestCase):
    """analyst.analyze()가 messages.create()를 그대로 쓸 수 있는지 검증."""

    def test_shim_success(self):
        with tempfile.TemporaryDirectory() as t:
            c, _ = _make_client(["response text"], t)
            with mock.patch("time.sleep"):
                resp = c.messages.create(model="m", max_tokens=100,
                                         system="sys",
                                         messages=[{"role": "user", "content": "hi"}])
            text = "".join(getattr(b, "text", "") for b in resp.content)
            self.assertEqual(text, "response text")

    def test_shim_raises_on_failure(self):
        from llm.client import _LlmError
        with tempfile.TemporaryDirectory() as t:
            c, _ = _make_client([_fake_ant.AuthenticationError()], t, max_retries=0)
            with mock.patch("time.sleep"):
                with self.assertRaises(_LlmError):
                    c.messages.create(model="m", max_tokens=100,
                                      messages=[{"role": "user", "content": "hi"}])


if __name__ == "__main__":
    unittest.main()
