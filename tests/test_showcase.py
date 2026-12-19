"""eval/showcase.py 검증: 실험 폴더 → 관제 화면 데이터·HTML."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import endpoint, make, write  # noqa: E402
from eval import showcase  # noqa: E402

T = 1763357400.0
HOSTS = [{"name": "h1", "role": "client", **endpoint("00:00:00:00:00:01", "10.0.0.1", "s1", 1)},
         {"name": "h4", "role": "attacker", **endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)},
         {"name": "gw", "role": "gateway", **endpoint("00:00:00:00:00:fe", "10.0.0.254", "s1", 5)}]


def build(d: Path, attack: bool = True, block: bool = False):
    d.mkdir(parents=True)
    (d / "meta.json").write_text(json.dumps({"run_id": d.name, "start_ts": T, "end_ts": T + 40,
                                             "hosts": HOSTS}), encoding="utf-8")
    with open(d / "labels.jsonl", "w", encoding="utf-8") as fh:
        if attack:
            write(fh, make("label", ts=T + 30, attack_id="a01", attack="arp_spoof", start_ts=T + 10,
                           end_ts=T + 30, attacker=endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4), target=None, evasive=False,
                           params={"spoofed_ip": "10.0.0.254"}))
    with open(d / "features_1s.jsonl", "w", encoding="utf-8") as fh:
        for i in range(40):
            for h in HOSTS:
                ep = {k: h[k] for k in ("mac", "ip", "sw", "port")}
                rep = 3 if (attack and h["name"] == "h4" and 10 <= i < 30) else 0
                fh.write(json.dumps({"type": "feat_host", "ts": T + i, "win": 1, "host": ep,
                                     "pkts": 5 + rep, "arp_rep_unsolicited": rep}) + "\n")
    if attack:
        with open(d / "alerts_rule.jsonl", "w", encoding="utf-8") as fh:
            write(fh, make("alert", ts=T + 11.5, alert_id="rule-1", detector="rule", source="arp",
                           attack="arp_spoof", score=1.0, attacker=endpoint("00:00:00:00:00:04", None, "s1", 4),
                           victim=None, feature_ts=T + 11, win=1, summary="사칭", evidence={}))
    if block:
        (d / "actions.jsonl").write_text(json.dumps({"type": "action", "ts": T + 12.0, "action": "block",
            "target": endpoint("00:00:00:00:00:04", None, "s1", 4), "alert_id": "rule-1", "reason": "x",
            "expires_ts": None, "ok": True, "install_ms": 3.0}) + "\n", encoding="utf-8")


class TestShowcase(unittest.TestCase):
    def test_panel_from_attack_run(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            build(d, block=True)
            p = showcase.build_panel(d)
            self.assertEqual(p["attack"], "arp_spoof")
            self.assertEqual(p["attacker"], "h4")
            self.assertEqual(p["win"], [10.0, 30.0])
            self.assertEqual(p["ind"]["vals"][15], 3)          # 공격 중 지표
            self.assertEqual(p["ind"]["vals"][5], 0)
            self.assertEqual(p["alerts"][0]["who"], "h4")
            self.assertEqual(p["actions"][0]["who"], "h4")
            self.assertEqual(p["arrow"]["from"], "h4")
            self.assertIn("gw", p["arrow"]["label"])

    def test_normal_panel_and_clip(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-normal"
            build(d, attack=False)
            p = showcase.build_panel(d, clip=20)
            self.assertIsNone(p["attack"])
            self.assertIsNone(p["win"])
            self.assertEqual(len(p["ind"]["vals"]), 21)
            self.assertEqual(p["full_dur"], 40)

    def test_render_html_self_contained(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            build(d)
            page = showcase.render([showcase.build_panel(d)], "제목 <x>")
            self.assertIn("제목 &lt;x&gt;", page)
            self.assertNotIn("<script src", page)            # 외부 스크립트 없음
            self.assertIn('"attacker":"h4"', page)


if __name__ == "__main__":
    unittest.main()
