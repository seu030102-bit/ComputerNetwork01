import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import ATTACKS, endpoint, make  # noqa: E402
from eval.incident import ADVICE, KO, incidents, render  # noqa: E402

T = 1_796_000_000.0
H4 = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)


def alert(ts, who=H4, attack="arp_spoof", i=1):
    return make("alert", ts=ts, alert_id=f"rule-{i}", detector="rule", source="r", attack=attack, score=1.0,
                attacker=who, victim=None, feature_ts=ts - 0.5, win=1, summary="요약 | 줄", evidence={})


def action(ts, who=H4, kind="block", ok=True, i=1):
    return make("action", ts=ts, action=kind, target=who, alert_id=f"rule-{i}", reason="r",
                expires_ts=None, ok=ok, install_ms=0.2)


class Grouping(unittest.TestCase):
    def test_same_device_is_one_incident(self):
        self.assertEqual(len(incidents([alert(T), alert(T + 5, attack="port_scan", i=2)], [action(T + 0.1)])), 1)

    def test_two_attackers_and_later_return_are_separate(self):
        h5 = endpoint("00:00:00:00:00:05", "10.0.0.5", "s2", 4)          # 포트 번호는 같고 스위치가 다름
        self.assertEqual(len(incidents([alert(T), alert(T + 1, h5, i=2), alert(T + 500, i=3)], [])), 3)

    def test_unknown_mac_takes_blocked_port(self):
        """가짜 MAC 공격의 경보에는 기기가 없다. 컨트롤러가 막은 포트로 묶는다."""
        none, port = endpoint(), endpoint(None, None, "s1", 4)
        got = incidents([alert(T, none, "mac_flood")], [action(T + 0.1, port)])
        self.assertEqual((len(got), got[0]["who"]["port"]), (1, 4))

    def test_repeat_without_location_joins_blocked_incident(self):
        none, port = endpoint(), endpoint(None, None, "s1", 4)
        got = incidents([alert(T, none, "mac_flood"), alert(T + 10, none, "mac_flood", 2)], [action(T + 0.1, port)])
        self.assertEqual(len(got), 1)

    def test_one_alert_blocking_two_ports_names_both(self):
        p4, p7 = endpoint(None, None, "s2", 4), endpoint(None, None, "s3", 7)
        got = incidents([alert(T, endpoint(), "mac_flood")], [action(T + 0.1, p4), action(T + 0.1, p7)])
        self.assertEqual([i["kinds"] for i in got], [["mac_flood"], ["mac_flood"]])

    def test_spoofed_ip_is_not_shown_as_attacker_ip(self):
        pre = action(T, endpoint(H4["mac"], "10.0.0.254", "s1", 4), "pre_drop")
        self.assertEqual(incidents([alert(T + 1)], [pre])[0]["who"]["ip"], "10.0.0.4")


class Report(unittest.TestCase):
    def render(self, **files):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20261227-000000-x"
            d.mkdir()
            (d / "meta.json").write_text("{}", encoding="utf-8")
            for name, rows in files.items():
                (d / name.replace("__", ".")).write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
            return render(d)

    def test_blocked_incident(self):
        s = self.render(alerts_rule__jsonl=[alert(T)], actions__jsonl=[action(T + 0.5)])
        self.assertIn("사건 1. ARP 스푸핑", s)
        self.assertIn("처음 보인 뒤 2.0초", s)
        self.assertIn("요약 / 줄", s)                                    # 표가 깨지지 않게

    def test_failed_block_is_not_reported_as_blocked(self):
        s = self.render(alerts_rule__jsonl=[alert(T)], actions__jsonl=[action(T + 0.5, ok=False)])
        self.assertIn("막지 못함", s)
        self.assertIn("차단 0건", s)

    def test_unblocked(self):
        s = self.render(alerts_rule__jsonl=[alert(T)], actions__jsonl=[action(T + 1), action(T + 2, kind="unblock")])
        self.assertIn("막았다가 해제함", s)

    def test_quiet_run_and_ground_truth_not_used(self):
        s = self.render(labels__jsonl=[{"attack": "syn_flood", "start_ts": T, "end_ts": T + 1}])
        self.assertIn("경보와 차단이 없었습니다", s)
        self.assertNotIn("SYN", s)

    def test_every_attack_has_advice(self):
        self.assertEqual(set(ADVICE), set(KO))
        self.assertTrue(set(KO) <= set(ATTACKS))
        self.assertEqual(set(ATTACKS) - set(KO) - {"normal"}, set())


if __name__ == "__main__":
    unittest.main()
