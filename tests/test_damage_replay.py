import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval.damage_replay import pairs, render, side  # noqa: E402

T = 1_796_000_000.0
H4 = {"mac": "00:00:00:00:00:04", "ip": "10.0.0.4", "sw": "s1", "port": 4}


def mkrun(d: Path, scn: str, enforce: bool, webs, blocked=False):
    d.mkdir(parents=True)
    notes = "seed=1" + ("" if enforce else ", enforce=0")
    (d / "meta.json").write_text(json.dumps({"scenario": scn, "notes": notes,
                                             "hosts": [{"name": "h1", "mac": "00:00:00:00:00:01"}]}), encoding="utf-8")
    (d / "labels.jsonl").write_text(json.dumps({"start_ts": T, "end_ts": T + 20,
                                               "attacker": H4, "attack": scn}), encoding="utf-8")
    rows = [{"probe": "web", "host": "h1", "ts": T + t, "ok": ok, "ms": 2.0} for t, ok in webs]
    (d / "impact.ndjson").write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    (d / "actions.jsonl").write_text(json.dumps({"action": "block", "ok": True, "ts": T + 1.5,
                                                "target": H4}) if blocked else "", encoding="utf-8")
    return d


class Side(unittest.TestCase):
    def test_cumulative_rate_and_block_time(self):
        with tempfile.TemporaryDirectory() as t:
            d = mkrun(Path(t) / "on", "arp_spoof", True,
                      [(0, True), (1, False), (2, True), (3, True)], blocked=True)
            s = side(d)
        self.assertEqual(s["enforce"], True)
        self.assertEqual(s["block_t"], 1.5)
        self.assertEqual(s["rate"][0], 100.0)        # 1/1
        self.assertEqual(s["rate"][1], 50.0)         # 2 tries, 1 ok
        self.assertEqual(s["rate"][3], 75.0)         # 4 tries, 3 ok
        self.assertEqual(s["summary"]["h1"], "3/4")

    def test_probes_before_attack_ignored(self):
        with tempfile.TemporaryDirectory() as t:
            d = mkrun(Path(t) / "off", "arp_spoof", False, [(-5, True), (1, False)])
            s = side(d)
        self.assertEqual(len(s["web_pts"]), 1)       # 공격 전 접속은 뺀다

    def test_missing_impact_returns_empty(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "x"
            d.mkdir()
            (d / "meta.json").write_text(json.dumps({"scenario": "arp_spoof"}), encoding="utf-8")
            self.assertEqual(side(d), {})


class Pairs(unittest.TestCase):
    def test_off_on_paired_by_scenario(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            mkrun(root / "a", "arp_spoof", False, [(1, False)])
            mkrun(root / "b", "arp_spoof", True, [(1, True)], blocked=True)
            mkrun(root / "c", "dhcp_rogue", False, [(1, True)])    # 짝 없음 → 빠짐
            got = pairs([root / "a", root / "b", root / "c"])
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["scenario"], "arp_spoof")
        self.assertFalse(got[0]["off"]["enforce"])
        self.assertTrue(got[0]["on"]["enforce"])
        self.assertIn("__DATA__" not in render(got, "t"), [True])
        self.assertIn("arp_spoof", render(got, "t"))


if __name__ == "__main__":
    unittest.main()
