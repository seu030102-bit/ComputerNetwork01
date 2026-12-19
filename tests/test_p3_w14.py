"""P3 14주차: 학습/검증/평가 분할, 종류별 임계치 고르기, 임계치 파일 (scikit-learn 불필요)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import endpoint, make  # noqa: E402
from model import tune  # noqa: E402
from model.infer import load_thresholds  # noqa: E402

T = 1763357400.0
ATK = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)


class TestSplit3(unittest.TestCase):
    def test_ten_reps_and_normal(self):
        with tempfile.TemporaryDirectory() as tmp:
            runs = []
            for scn, n in (("mac_flood", 10), ("normal", 6)):
                for i in range(n):
                    d = Path(tmp) / f"2026-{i:02d}-{scn}"
                    d.mkdir()
                    (d / "meta.json").write_text(json.dumps({"scenario": scn, "hosts": []}))
                    runs.append(d)
            sp = tune.split3(runs)
            names = {k: sorted(p.name for p in v) for k, v in sp.items()}
            self.assertEqual(names["test"][-3:], ["2026-07-mac_flood", "2026-08-mac_flood", "2026-09-mac_flood"])
            self.assertIn("2026-05-mac_flood", names["val"])
            self.assertEqual(sum("normal" in n for n in names["train"]), 1)   # 6 = 1 + 2 + 3
            self.assertFalse(set(names["test"]) & set(names["val"]))


class TestJudge(unittest.TestCase):
    def test_per_class_counts(self):
        lab = make("label", ts=T + 60, attack_id="a01", attack="mac_flood", start_ts=T + 30,
                   end_ts=T + 60, attacker=ATK, target=None, evasive=False, params={})

        def alert(attack, ts):
            return make("alert", ts=ts, alert_id="ai-1", detector="ai", source="t", attack=attack,
                        score=1.0, attacker=ATK, victim=None, feature_ts=ts, win=1, summary="x",
                        evidence={})
        j = tune.judge([alert("mac_flood", T + 31), alert("dhcp_rogue", T + 40),
                        alert("arp_spoof", T + 200)], [lab])
        self.assertEqual(j["detected"]["mac_flood"], 1)
        self.assertEqual(j["fp"]["dhcp_rogue"], 1)          # 공격 중 다른 종류 → 틀린 경보
        self.assertEqual(j["fp_normal"]["arp_spoof"], 1)    # 공격 밖 → 정상 구간 오탐
        self.assertEqual(j["fp_normal"]["dhcp_rogue"], 0)


class TestThresholdFile(unittest.TestCase):
    def test_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "th.json"
            f.write_text(json.dumps({"default": 0.5, "per_attack": {"arp_spoof": 0.95}}))
            self.assertEqual(load_thresholds(f), (0.5, {"arp_spoof": 0.95}))
        self.assertEqual(load_thresholds(None), (None, {}))


if __name__ == "__main__":
    unittest.main()
