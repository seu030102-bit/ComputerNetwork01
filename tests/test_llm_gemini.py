"""Gemini 제공자 선택과 REST 호출. 실제 API는 부르지 않는다."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from llm.analyst import (  # noqa: E402
    active_provider, default_model, make_client, read_gemini_key,
)
from llm.client import LlmClient, _gemini_text  # noqa: E402


def _env(**kw):
    drop = ("ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY_FILE",
            "CURSOR_API_KEY", "CURSOR_API_KEY_FILE",
            "GEMINI_API_KEY", "GOOGLE_API_KEY", "GEMINI_API_KEY_FILE",
            "LLM_PROVIDER", "LLM_MODEL")
    base = {k: v for k, v in os.environ.items() if k not in drop}
    return mock.patch.dict(os.environ, {**base, **kw}, clear=True)


class _FakeResp:
    def __init__(self, payload: dict):
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def read(self):
        return json.dumps(self._payload).encode("utf-8")


class TestGeminiKey(unittest.TestCase):
    def test_gemini_key_from_env(self):
        with _env(GEMINI_API_KEY=" gem_test ", GEMINI_API_KEY_FILE="/nonexistent/key"):
            self.assertEqual(read_gemini_key(), "gem_test")

    def test_google_api_key_fallback(self):
        with _env(GOOGLE_API_KEY=" g_test ", GEMINI_API_KEY_FILE="/nonexistent/key"):
            self.assertEqual(read_gemini_key(), "g_test")

    def test_auto_prefers_gemini_over_cursor(self):
        with _env(GEMINI_API_KEY="gem_test", CURSOR_API_KEY="crsr_test",
                  ANTHROPIC_API_KEY_FILE="/nonexistent/a",
                  GEMINI_API_KEY_FILE="/nonexistent/g",
                  CURSOR_API_KEY_FILE="/nonexistent/c"):
            self.assertEqual(active_provider(), "gemini")
            self.assertEqual(default_model(), "gemini-3.5-flash-lite")
            client = make_client()
            self.assertIsNotNone(client)
            self.assertEqual(client._provider, "gemini")

    def test_forced_gemini_without_key_is_none(self):
        with _env(LLM_PROVIDER="gemini", CURSOR_API_KEY="crsr_test",
                  ANTHROPIC_API_KEY_FILE="/nonexistent/a",
                  GEMINI_API_KEY_FILE="/nonexistent/g",
                  CURSOR_API_KEY_FILE="/nonexistent/c"):
            self.assertIsNone(active_provider())
            self.assertIsNone(make_client())


class TestGeminiCall(unittest.TestCase):
    def test_gemini_text_joins_parts(self):
        text = _gemini_text({
            "candidates": [{"content": {"parts": [{"text": '{"a":'}, {"text": "1}"}]}}],
        })
        self.assertEqual(text, '{"a":1}')

    def test_generate_content_success(self):
        payload = {
            "candidates": [{"content": {"parts": [{"text": '{"decision":"attack"}'}]}}],
            "usageMetadata": {"promptTokenCount": 11, "candidatesTokenCount": 7},
        }
        captured = {}

        def _urlopen(req, timeout=0):
            captured["url"] = req.full_url
            captured["headers"] = {k.lower(): v for k, v in req.header_items()}
            captured["timeout"] = timeout
            captured["body"] = json.loads(req.data.decode("utf-8"))
            return _FakeResp(payload)

        with tempfile.TemporaryDirectory() as t:
            c = LlmClient("gem_secret", provider="gemini", _log_dir=Path(t))
            with mock.patch("urllib.request.urlopen", side_effect=_urlopen):
                r = c.call("prompt-body", max_tokens=50, purpose="test",
                           system="sys")
            self.assertTrue(r["ok"])
            self.assertEqual(r["text"], '{"decision":"attack"}')
            self.assertEqual(r["input_tokens"], 11)
            self.assertIn("gemini-3.5-flash-lite:generateContent", captured["url"])
            self.assertNotIn("gem_secret", captured["url"])
            self.assertEqual(captured["headers"].get("x-goog-api-key"), "gem_secret")
            self.assertEqual(captured["body"]["systemInstruction"]["parts"][0]["text"], "sys")
            log = (Path(t) / "calls.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("gem_secret", log)
            self.assertNotIn("prompt-body", log)

    def test_http_401_not_retried(self):
        err = urllib.error.HTTPError(
            "https://example.invalid", 401, "no", hdrs=None, fp=None)
        with tempfile.TemporaryDirectory() as t:
            c = LlmClient("gem_secret", provider="gemini", _log_dir=Path(t))
            c._max_retries = 2
            with mock.patch("urllib.request.urlopen", side_effect=err) as mk:
                r = c.call("p", max_tokens=20, purpose="test")
            self.assertFalse(r["ok"])
            self.assertEqual(r["error_type"], "_GeminiHttpError")
            self.assertEqual(mk.call_count, 1)


if __name__ == "__main__":
    unittest.main()
