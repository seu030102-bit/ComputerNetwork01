"""Cursor 제공자 선택과 SDK 호출. 실제 API는 부르지 않는다."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from llm.analyst import active_provider, default_model, make_client, read_cursor_key  # noqa: E402
from llm.client import LlmClient  # noqa: E402


def _env(**kw):
    drop = ("ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY_FILE",
            "CURSOR_API_KEY", "CURSOR_API_KEY_FILE",
            "GEMINI_API_KEY", "GOOGLE_API_KEY", "GEMINI_API_KEY_FILE",
            "LLM_PROVIDER", "LLM_MODEL")
    base = {k: v for k, v in os.environ.items() if k not in drop}
    return mock.patch.dict(os.environ, {**base, **kw}, clear=True)


class TestCursorKey(unittest.TestCase):
    def test_cursor_key_from_env(self):
        with _env(CURSOR_API_KEY=" crsr_test ", CURSOR_API_KEY_FILE="/nonexistent/key"):
            self.assertEqual(read_cursor_key(), "crsr_test")

    def test_auto_prefers_anthropic_when_both_exist(self):
        with _env(ANTHROPIC_API_KEY="sk-test", CURSOR_API_KEY="crsr_test",
                  ANTHROPIC_API_KEY_FILE="/nonexistent/a",
                  GEMINI_API_KEY_FILE="/nonexistent/g",
                  CURSOR_API_KEY_FILE="/nonexistent/c"):
            self.assertEqual(active_provider(), "anthropic")

    def test_auto_falls_back_to_cursor(self):
        with _env(CURSOR_API_KEY="crsr_test",
                  ANTHROPIC_API_KEY_FILE="/nonexistent/a",
                  GEMINI_API_KEY_FILE="/nonexistent/g",
                  CURSOR_API_KEY_FILE="/nonexistent/c"):
            self.assertEqual(active_provider(), "cursor")
            self.assertEqual(default_model(), "composer-2.5")

    def test_forced_cursor_without_key_is_none(self):
        with _env(LLM_PROVIDER="cursor", ANTHROPIC_API_KEY="sk-test",
                  ANTHROPIC_API_KEY_FILE="/nonexistent/a",
                  GEMINI_API_KEY_FILE="/nonexistent/g",
                  CURSOR_API_KEY_FILE="/nonexistent/c"):
            self.assertIsNone(active_provider())
            self.assertIsNone(make_client())


class TestCursorCall(unittest.TestCase):
    def test_cursor_prompt_success(self):
        fake = ModuleType("cursor_sdk")
        fake.Agent = SimpleNamespace(
            prompt=lambda *_a, **_k: SimpleNamespace(status="finished", result='{"ok":true}'))
        fake.AgentOptions = lambda **kw: kw
        fake.LocalAgentOptions = lambda **kw: kw
        with tempfile.TemporaryDirectory() as t:
            c = LlmClient("crsr_test", provider="cursor", _log_dir=Path(t))
            with mock.patch.dict(sys.modules, {"cursor_sdk": fake}):
                r = c.call("prompt", max_tokens=50, purpose="test")
            self.assertTrue(r["ok"])
            self.assertEqual(r["text"], '{"ok":true}')
            log = (Path(t) / "calls.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("crsr_test", log)
            self.assertNotIn("prompt", log)

    def test_missing_sdk_logged(self):
        with tempfile.TemporaryDirectory() as t:
            c = LlmClient("crsr_test", provider="cursor", _log_dir=Path(t))
            with mock.patch.dict(sys.modules, {"cursor_sdk": None}):
                r = c.call("p", max_tokens=50, purpose="test")
            self.assertFalse(r["ok"])
            self.assertEqual(r["error_type"], "ImportError")


if __name__ == "__main__":
    unittest.main()
