"""P3 13주차: 실험 단위 분할(--test-last), 회피 비교표 집계 (scikit-learn 불필요)."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from model.compare import aggregate, render  # noqa: E402
from model.train import run_split  # noqa: E402


def meta(run, scn, source="lab"):
    return {"run": run, "scenario": scn, "source": source}


class TestRunSplit(unittest.TestCase):
    def setUp(self):
        self.meta = ([meta(f"2026-{i:02d}-mac_flood", "mac_flood") for i in range(10)]
                     + [meta(f"2026-{i:02d}-mac_flood_slow", "mac_flood_slow") for i in range(10)]
                     + [meta("2026-00-normal", "normal")])

    def test_last_one_is_default(self):
        _, te, runs = run_split(self.meta)
        self.assertEqual(runs, ["2026-09-mac_flood", "2026-09-mac_flood_slow"])

    def test_last_three(self):
        _, _, runs = run_split(self.meta, last=3)
        self.assertEqual(sum("mac_flood_slow" in r for r in runs), 3)
        self.assertNotIn("2026-00-normal", runs)      # 실험 1개뿐인 시나리오는 train에

    def test_forced_evasion_all_test(self):
        tr, te, runs = run_split(self.meta, force_test=["_slow"], last=3)
        self.assertEqual(sum("_slow" in r for r in runs), 10)
        self.assertFalse(any("_slow" in self.meta[i]["run"] for i in tr))


class TestCompare(unittest.TestCase):
    def test_aggregate_and_render(self):
        r1 = {"per_det": {"rule": {"attacks": 1, "detected": 0, "fp": 0, "fp_normal": 0,
                                   "alerts": 0, "det_time": None},
                          "ai": {"attacks": 1, "detected": 1, "fp": 1, "fp_normal": 1,
                                 "alerts": 2, "det_time": 1.5}}}
        agg = aggregate([("mac_flood_slow", r1), ("mac_flood_slow", r1)])
        self.assertEqual(agg["mac_flood_slow"]["ai"]["detected"], 2)
        self.assertEqual(agg["mac_flood_slow"]["rule"]["detected"], 0)
        md = render(agg, "t")
        self.assertIn("| mac_flood_slow | O | 2 | 0/2 | 2/2 | - | 1.50 | 0 (0) | 2 (2) |", md)


if __name__ == "__main__":
    unittest.main()
