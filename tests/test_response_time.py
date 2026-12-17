"""eval/response_time.py 단위 테스트."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "eval"))

from common.records import endpoint, make, write  # noqa: E402
import response_time as rt                        # noqa: E402

T = 1763357400.0
ATK = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)
FAKE_ATK = endpoint(None, None, None, None)


def _build(d: Path, scenario: str, attack: str,
           det_offset: float = 2.0,
           blk_offset: float | None = 3.0,
           fake_mac: bool = False) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    attacker = FAKE_ATK if fake_mac else ATK
    (d / "meta.json").write_text(
        json.dumps({"v": 1, "run_id": d.name, "scenario": scenario}),
        encoding="utf-8")
    with open(d / "labels.jsonl", "w", encoding="utf-8") as fh:
        write(fh, make("label", ts=T + 60, attack_id="a01", attack=attack,
                       start_ts=T + 30, end_ts=T + 60,
                       attacker=attacker, target=None, evasive=False, params={}))
    with open(d / "alerts_rule.jsonl", "w", encoding="utf-8") as fh:
        write(fh, make("alert", ts=T + 30 + det_offset,
                       alert_id="rule-1", detector="rule",
                       source="x", attack=attack, score=1.0,
                       attacker=attacker, victim=None,
                       feature_ts=T + 30 + det_offset, win=1, summary="", evidence={}))
    if blk_offset is not None:
        with open(d / "actions.jsonl", "w", encoding="utf-8") as fh:
            write(fh, make("action", ts=T + 30 + blk_offset, action="block",
                           target=attacker, alert_id="rule-1", reason="test",
                           expires_ts=None, ok=True, install_ms=10.0))
    return d


class TestComputeRun(unittest.TestCase):
    def test_detection_time_correct(self):
        with tempfile.TemporaryDirectory() as t:
            d = _build(Path(t) / "run1", "arp_spoof", "arp_spoof",
                       det_offset=2.0, blk_offset=None)
            r = rt.compute_run(d)
            self.assertIsNotNone(r)
            self.assertAlmostEqual(r["per_det"]["rule"]["det_times"][0], 2.0, places=5)

    def test_block_time_and_delay(self):
        with tempfile.TemporaryDirectory() as t:
            d = _build(Path(t) / "run1", "arp_spoof", "arp_spoof",
                       det_offset=1.5, blk_offset=2.5)
            r = rt.compute_run(d)
            self.assertAlmostEqual(r["per_det"]["rule"]["blk_times"][0], 2.5, places=5)
            self.assertAlmostEqual(r["per_det"]["rule"]["blk_delays"][0], 1.0, places=5)

    def test_no_actions_empty_block(self):
        with tempfile.TemporaryDirectory() as t:
            d = _build(Path(t) / "run1", "arp_spoof", "arp_spoof",
                       det_offset=1.0, blk_offset=None)
            r = rt.compute_run(d)
            self.assertEqual(r["per_det"]["rule"]["blk_times"], [])
            self.assertFalse(r["has_actions"])

    def test_mac_flood_no_block_flag(self):
        with tempfile.TemporaryDirectory() as t:
            d = _build(Path(t) / "run1", "mac_flood", "mac_flood",
                       det_offset=1.5, blk_offset=None, fake_mac=True)
            r = rt.compute_run(d)
            self.assertEqual(r["per_det"]["rule"]["no_block"], 1)

    def test_missing_meta_returns_none(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "empty"
            d.mkdir()
            (d / "labels.jsonl").write_text("")
            self.assertIsNone(rt.compute_run(d))

    def test_scenario_from_meta(self):
        with tempfile.TemporaryDirectory() as t:
            d = _build(Path(t) / "run1", "arp_spoof_slow", "arp_spoof",
                       det_offset=1.5, blk_offset=None)
            r = rt.compute_run(d)
            self.assertEqual(r["scenario"], "arp_spoof_slow")


class TestAggregate(unittest.TestCase):
    def _two_runs(self, d_base: Path):
        r1 = rt.compute_run(_build(d_base / "r1", "arp_spoof", "arp_spoof",
                                   det_offset=1.0, blk_offset=2.0))
        r2 = rt.compute_run(_build(d_base / "r2", "arp_spoof", "arp_spoof",
                                   det_offset=3.0, blk_offset=4.0))
        return [r1, r2]

    def test_det_times_accumulated(self):
        with tempfile.TemporaryDirectory() as t:
            runs = self._two_runs(Path(t))
            agg, _ = rt.aggregate(runs)
            self.assertEqual(len(agg["arp_spoof"]["rule"]["det_times"]), 2)

    def test_median_correct(self):
        import statistics
        with tempfile.TemporaryDirectory() as t:
            runs = self._two_runs(Path(t))
            agg, _ = rt.aggregate(runs)
            med = statistics.median(agg["arp_spoof"]["rule"]["det_times"])
            self.assertAlmostEqual(med, 2.0, places=5)

    def test_has_actions_flag(self):
        with tempfile.TemporaryDirectory() as t:
            r1 = rt.compute_run(_build(Path(t) / "r1", "arp_spoof", "arp_spoof",
                                       det_offset=1.0, blk_offset=2.0))
            _, has_actions = rt.aggregate([r1])
            self.assertTrue(has_actions)

    def test_no_actions_flag(self):
        with tempfile.TemporaryDirectory() as t:
            r1 = rt.compute_run(_build(Path(t) / "r1", "arp_spoof", "arp_spoof",
                                       det_offset=1.0, blk_offset=None))
            _, has_actions = rt.aggregate([r1])
            self.assertFalse(has_actions)


class TestRenderMd(unittest.TestCase):
    def _agg(self):
        with tempfile.TemporaryDirectory() as t:
            r = rt.compute_run(_build(Path(t) / "r1", "arp_spoof", "arp_spoof",
                                      det_offset=1.5, blk_offset=2.5))
            return rt.aggregate([r])

    def test_contains_scenario(self):
        agg, has_actions = self._agg()
        md = rt.render_md(agg, has_actions)
        self.assertIn("arp_spoof", md)

    def test_no_actions_shows_rehearsal(self):
        with tempfile.TemporaryDirectory() as t:
            r = rt.compute_run(_build(Path(t) / "r1", "arp_spoof", "arp_spoof",
                                      det_offset=1.5, blk_offset=None))
            agg, has_actions = rt.aggregate([r])
        md = rt.render_md(agg, has_actions)
        self.assertIn("임시", md)
        self.assertIn("리허설", md)

    def test_mac_flood_no_block_note(self):
        with tempfile.TemporaryDirectory() as t:
            r = rt.compute_run(_build(Path(t) / "r1", "mac_flood", "mac_flood",
                                      det_offset=1.5, blk_offset=2.0,
                                      fake_mac=True))
        agg, has_actions = rt.aggregate([r])
        md = rt.render_md(agg, has_actions)
        self.assertIn("가짜 MAC", md)


if __name__ == "__main__":
    unittest.main()
