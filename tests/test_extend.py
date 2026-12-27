import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import endpoint, make  # noqa: E402
from env.scenarios import SCENARIOS  # noqa: E402
from model.extend import EXT, split_new  # noqa: E402

T = 1_796_000_000.0


class Split(unittest.TestCase):
    def test_last_runs_of_each_scenario_are_validation(self):
        runs = [Path(f"20261227-00000{i}-{s}") for s in ("dns_spoof", "http_flood") for i in range(5)]
        train, val = split_new(runs)
        self.assertEqual((len(train), len(val)), (6, 4))
        self.assertFalse(set(train) & set(val))
        self.assertTrue(all(r.name[14] in "34" for r in val))

    def test_single_run_goes_to_training(self):
        self.assertEqual(split_new([Path("20261227-000001-dns_spoof")])[1], [])

    def test_only_http_req_added(self):
        self.assertEqual(EXT[-1], "http_req")
        self.assertEqual(len(EXT), 21)


class NormalScene(unittest.TestCase):
    def test_ten_minutes_without_attack(self):
        s = SCENARIOS["normal_10min"]
        self.assertEqual((s.attack, s.duration), ("normal", 600.0))


class RulesOff(unittest.TestCase):
    def feed(self, off: str) -> int:
        from capture.live import RuleBridge
        with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, {"RULES_OFF": off}):
            b = RuleBridge(Path(t), None)
            b.feed(make("feat_host", ts=T, win=1, host=endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4),
                        tcp_syn=100, dst_ports=1, dst_ips=1))
            b.close()
            return b.count

    def test_disabled_rule_is_silent_and_default_is_on(self):
        self.assertEqual((self.feed(""), self.feed("syn_flood"), self.feed("dns_spoof")), (1, 0, 1))


if __name__ == "__main__":
    unittest.main()
