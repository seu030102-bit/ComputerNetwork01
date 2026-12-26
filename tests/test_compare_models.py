"""모델 비교 스크립트(model/compare_models.py)의 채점 규칙 시험. 학습은 하지 않는다."""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from model.compare_models import FEATURES, GROUPS, row_alarms  # noqa: E402


def data(rows, seg=()):
    """rows: (실험, ts, mac, 라벨, 평상시인지)"""
    return SimpleNamespace(
        y=[r[3] for r in rows], clean=[r[4] for r in rows],
        meta=[{"run": r[0], "ts": r[1], "mac": r[2], "ambiguous": False} for r in rows],
        seg_meta=[{"run": r[0], "ts": r[1], "attack": r[2], "clean": r[3]} for r in seg])


class RowAlarms(unittest.TestCase):
    def test_run_counts_once_and_false_alarms_are_split(self):
        d = data([("a", 1, "h1", "normal", True), ("a", 5, "h1", "normal", True),    # 10초 안: 한 건
                  ("a", 20, "h4", "syn_flood", False), ("a", 21, "h4", "syn_flood", False),
                  ("a", 21, "h1", "normal", False),                                  # 공격에 반응한 피해자
                  ("b", 20, "h4", "syn_flood", False)])
        r = row_alarms(d, [1, 1, 1, 1, 1, 0])
        self.assertEqual(r["by"], {"syn_flood": [1, 2, 1]})
        self.assertEqual((r["quiet"], r["during"]), (1, 1))

    def test_segment_only_anomaly_counts_as_network_level(self):
        d = data([("a", 20, "?", "mac_flood", False)], [("a", 20, "mac_flood", False), ("a", 1, None, True)])
        r = row_alarms(d, [0], [1, 1])
        self.assertEqual(r["by"], {"mac_flood": [0, 1, 1]})
        self.assertEqual(r["quiet"], 1)

    def test_feature_groups_are_real_features(self):
        for name, feats in GROUPS.items():
            self.assertTrue(feats and set(feats) <= set(FEATURES), name)


if __name__ == "__main__":
    unittest.main()
