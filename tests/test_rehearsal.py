"""env/rehearsal.py 장면 판정 테스트 (Mininet 불필요)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from env.rehearsal import SETS, judge, to_markdown  # noqa: E402
from env.scenarios import SCENARIOS  # noqa: E402

ATTACKER = {"mac": "00:00:00:00:00:04", "port": 4}
LABELS = [{"start_ts": 100.0, "attacker": ATTACKER}]


def alert(ts):
    return {"ts": ts}


def block(ts, mac="00:00:00:00:00:04", port=4, ok=True):
    return {"ts": ts, "action": "block", "ok": ok, "target": {"mac": mac, "port": port}}


class TestJudge(unittest.TestCase):
    def test_block_pass_reports_times(self):
        r = judge("arp_spoof", "block", LABELS, [alert(101.5)], [block(101.7)])
        self.assertTrue(r.ok)
        self.assertAlmostEqual(r.detect_s, 1.5)
        self.assertAlmostEqual(r.block_s, 1.7)

    def test_block_needs_successful_action(self):
        r = judge("arp_spoof", "block", LABELS, [alert(101.0)], [block(101.2, ok=False)])
        self.assertFalse(r.ok)
        self.assertIn("차단 없음", r.note)

    def test_blocking_innocent_host_fails(self):
        r = judge("arp_spoof", "block", LABELS, [alert(101.0)],
                  [block(101.2), block(103.0, mac="00:00:00:00:00:01", port=1)])
        self.assertFalse(r.ok)
        self.assertIn("공격자가 아닌 대상", r.note)

    def test_port_only_block_matches_attacker_port(self):
        r = judge("mac_flood", "block", LABELS, [alert(101.0)], [block(101.1, mac=None)])
        self.assertTrue(r.ok)

    def test_alert_before_attack_fails(self):
        r = judge("arp_spoof", "block", LABELS, [alert(95.0), alert(101.0)], [block(101.2)])
        self.assertFalse(r.ok)
        self.assertIn("공격 전 경보 1개", r.note)

    def test_evade_passes_only_without_alert(self):
        self.assertTrue(judge("port_scan_slow", "evade", LABELS, [], []).ok)
        self.assertFalse(judge("port_scan_slow", "evade", LABELS, [alert(130.0)], []).ok)

    def test_ai_scene_passes_when_only_ai_detects_and_blocks(self):
        r = judge("dhcp_starve_slow", "ai", LABELS, [alert(101.4)], [block(101.6, mac=None)],
                  rule_alerts=[])
        self.assertTrue(r.ok)
        self.assertAlmostEqual(r.detect_s, 1.4)
        self.assertAlmostEqual(r.block_s, 1.6)

    def test_ai_scene_fails_when_rule_also_detects(self):
        r = judge("dhcp_starve_slow", "ai", LABELS, [alert(101.4)], [block(101.6, mac=None)],
                  rule_alerts=[alert(102.0)])
        self.assertFalse(r.ok)
        self.assertIn("규칙이 탐지함", r.note)

    def test_ai_scene_needs_ai_alert_and_block(self):
        r = judge("dhcp_starve_slow", "ai", LABELS, [], [], rule_alerts=[])
        self.assertFalse(r.ok)
        self.assertIn("AI 경보 없음", r.note)
        self.assertIn("차단 없음", r.note)

    def test_ai_scene_counts_alert_before_attack(self):
        r = judge("dhcp_starve_slow", "ai", LABELS, [alert(101.4)], [block(101.6, mac=None)],
                  rule_alerts=[alert(95.0)])
        self.assertFalse(r.ok)
        self.assertIn("공격 전 경보 1개", r.note)

    def test_quiet_scene_passes_only_without_blocks(self):
        r = judge("dhcp_join_6", "quiet", [], [], [], rule_alerts=[alert(101.0)])
        self.assertTrue(r.ok)                       # 경보는 메모에만 남기고, 막지 않으면 통과
        self.assertIn("경보 1건", r.note)
        r = judge("dhcp_join_6", "quiet", [], [], [block(101.6, mac=None)], rule_alerts=[])
        self.assertFalse(r.ok)
        self.assertIn("차단 1건", r.note)

    def test_missing_label_fails(self):
        self.assertFalse(judge("arp_spoof", "block", [], [], []).ok)

    def test_scene_names_exist_and_table_counts(self):
        for scenes in SETS.values():
            for name, expect, _ in scenes:
                self.assertIn(name, SCENARIOS)
                self.assertIn(expect, ("block", "evade", "ai", "quiet"))
        text = to_markdown([judge("port_scan_slow", "evade", LABELS, [], [])])
        self.assertIn("통과 1 / 1", text)


if __name__ == "__main__":
    unittest.main()
