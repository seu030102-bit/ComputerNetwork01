"""규모 확장 시험 표 (eval/scale_table.py)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval.scale_table import load_table, postchecks, split_load, traffic_table  # noqa: E402

T = 1798300000.0


def _run(base: Path, name: str, scenario: str, start: float, end: float, notes: str) -> Path:
    d = base / name
    d.mkdir()
    (d / "meta.json").write_text(json.dumps({"scenario": scenario, "start_ts": start, "end_ts": end,
                                             "topology": "10 switches, 47 hosts", "notes": notes}),
                                 encoding="utf-8")
    rows = []
    for w in range(3):                        # 창 3개, 창마다 호스트 2+w개
        for h in range(2 + w):
            rows.append({"type": "feat_host", "ts": start + w, "pkts": 10,
                         "host": {"mac": f"m{h}"}, "extra": {"lag_ms": 100.0 * (w + 1)}})
    (d / "features_1s.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return d


class TestScaleTable(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.normal = _run(base, "a", "large_normal_5min", T, T + 100, "attack=normal, postcheck=9/9")
        self.attack = _run(base, "b", "large_arp_spoof", T + 200, T + 260, "attack=arp_spoof, postcheck=8/9")

    def tearDown(self):
        self.tmp.cleanup()

    def test_traffic_counts_hosts_packets_and_lag(self):
        t = traffic_table([self.normal, self.attack])
        self.assertIn("| large_arp_spoof | 1 | 3 / 4 | 30 / 40 | 200 / 200 / 300 |", t)

    def test_load_split_skips_startup_and_gaps(self):
        load = [{"ts": T + 5, "role": "SDN 컨트롤러", "cpu": 99.0, "mb": 1},     # 켜진 직후: 뺌
                {"ts": T + 50, "role": "SDN 컨트롤러", "cpu": 2.0, "mb": 60},
                {"ts": T + 150, "role": "SDN 컨트롤러", "cpu": 80.0, "mb": 1},   # 실험 사이: 뺌
                {"ts": T + 230, "role": "SDN 컨트롤러", "cpu": 4.0, "mb": 70}]
        parts = split_load(load, [self.normal, self.attack])
        self.assertEqual([r["cpu"] for r in parts["정상"]], [2.0])
        self.assertEqual([r["cpu"] for r in parts["공격"]], [4.0])
        self.assertIn("| SDN 컨트롤러 | 2% / 2% / 2% | 4% / 4% / 4% | 70MB |", load_table(parts))

    def test_postchecks_summed(self):
        self.assertEqual(postchecks([self.normal, self.attack]), "공격 뒤 정상 통신 확인: 실험 2회, ping 쌍 17/18 성공")


if __name__ == "__main__":
    unittest.main()
