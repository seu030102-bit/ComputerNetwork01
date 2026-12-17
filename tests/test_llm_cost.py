"""eval/llm_cost.py 단위 테스트 (가짜 로그 사용)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "eval"))

import llm_cost as lc  # noqa: E402

T = 1796100000.0


def _make_log(calls: list[dict], tmpdir: str) -> Path:
    f = Path(tmpdir) / "calls.jsonl"
    with open(f, "w", encoding="utf-8") as fh:
        for c in calls:
            fh.write(json.dumps(c) + "\n")
    return f


def _call(ok=True, error_type=None, in_tok=10, out_tok=20,
          latency_ms=50.0, model="claude-haiku-5-5", retries=0):
    return {"ts": T, "purpose": "alert_analysis", "model": model,
            "ok": ok, "error_type": error_type,
            "input_tokens": in_tok, "output_tokens": out_tok,
            "latency_ms": latency_ms, "retries": retries}


class TestLoadCalls(unittest.TestCase):
    def test_empty_file_returns_empty(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "calls.jsonl"
            f.write_text("", encoding="utf-8")
            self.assertEqual(lc.load_calls(f), [])

    def test_nonexistent_returns_empty(self):
        self.assertEqual(lc.load_calls(Path("/nonexistent/calls.jsonl")), [])

    def test_entries_loaded(self):
        with tempfile.TemporaryDirectory() as t:
            f = _make_log([_call(), _call(ok=False, error_type="cap")], t)
            calls = lc.load_calls(f)
            self.assertEqual(len(calls), 2)
            self.assertTrue(calls[0]["ok"])
            self.assertFalse(calls[1]["ok"])


class TestComputeStats(unittest.TestCase):
    def test_empty_calls_returns_empty(self):
        self.assertEqual(lc.compute_stats([]), {})

    def test_counts_correct(self):
        calls = [_call(), _call(), _call(ok=False, error_type="TimeoutError")]
        s = lc.compute_stats(calls)
        self.assertEqual(s["n_calls"], 3)
        self.assertEqual(s["n_ok"], 2)
        self.assertEqual(s["n_fail"], 1)
        self.assertAlmostEqual(s["success_rate"], 2 / 3)

    def test_errors_aggregated(self):
        calls = [
            _call(ok=False, error_type="TimeoutError"),
            _call(ok=False, error_type="TimeoutError"),
            _call(ok=False, error_type="cap"),
        ]
        s = lc.compute_stats(calls)
        self.assertEqual(s["errors"]["TimeoutError"], 2)
        self.assertEqual(s["errors"]["cap"], 1)

    def test_latency_median(self):
        calls = [_call(latency_ms=100.0), _call(latency_ms=200.0), _call(latency_ms=300.0)]
        s = lc.compute_stats(calls)
        self.assertAlmostEqual(s["latency_median"], 200.0)

    def test_latency_p95(self):
        calls = [_call(latency_ms=float(i)) for i in range(1, 21)]
        s = lc.compute_stats(calls)
        self.assertIsNotNone(s["latency_p95"])

    def test_token_totals(self):
        calls = [_call(in_tok=10, out_tok=20), _call(in_tok=30, out_tok=40)]
        s = lc.compute_stats(calls)
        self.assertEqual(s["total_input_tokens"], 40)
        self.assertEqual(s["total_output_tokens"], 60)
        self.assertAlmostEqual(s["avg_input_tokens"], 20.0)

    def test_models_collected(self):
        calls = [_call(model="m1"), _call(model="m2"), _call(model="m1")]
        s = lc.compute_stats(calls)
        self.assertEqual(set(s["models"]), {"m1", "m2"})


class TestComputeCost(unittest.TestCase):
    def _stats(self, in_tok=1_000_000, out_tok=500_000):
        return {"total_input_tokens": in_tok, "total_output_tokens": out_tok}

    def _pricing(self, in_rate, out_rate):
        return {"models": {"test-model": {"input_per_1m": in_rate,
                                          "output_per_1m": out_rate,
                                          "currency": "USD"}}}

    def test_cost_calculated(self):
        c = lc.compute_cost(self._stats(), self._pricing(1.0, 2.0), "test-model")
        self.assertIsNotNone(c)
        self.assertAlmostEqual(c["total_cost"], 1.0 + 2.0 * 0.5)

    def test_null_rate_returns_none(self):
        c = lc.compute_cost(self._stats(), self._pricing(None, 2.0), "test-model")
        self.assertIsNone(c)

    def test_unknown_model_returns_none(self):
        c = lc.compute_cost(self._stats(), self._pricing(1.0, 2.0), "other-model")
        self.assertIsNone(c)

    def test_empty_pricing_returns_none(self):
        c = lc.compute_cost(self._stats(), {}, "any-model")
        self.assertIsNone(c)


class TestRenderMd(unittest.TestCase):
    def test_no_calls_shows_message(self):
        md = lc.render_md({}, {}, Path("/no/log"))
        self.assertIn("로그가 없습니다", md)

    def test_contains_call_counts(self):
        calls = [_call(), _call(ok=False, error_type="cap")]
        s = lc.compute_stats(calls)
        md = lc.render_md(s, {}, Path("test"))
        self.assertIn("2", md)   # 총 호출 수

    def test_no_pricing_shows_note(self):
        s = lc.compute_stats([_call()])
        md = lc.render_md(s, {}, Path("test"))
        self.assertIn("단가 미확인", md)

    def test_with_pricing_shows_cost(self):
        pricing = {"models": {"claude-haiku-5-5": {
            "input_per_1m": 1.0, "output_per_1m": 2.0, "currency": "USD"}}}
        s = lc.compute_stats([_call(model="claude-haiku-5-5",
                                    in_tok=1_000_000, out_tok=1_000_000)])
        md = lc.render_md(s, pricing, Path("test"))
        self.assertIn("USD", md)
        self.assertIn("비용", md)


if __name__ == "__main__":
    unittest.main()
