"""sdn/portwatch 검증: 구간 경보(mac_flood·dhcp_starve)의 공격 포트 찾기."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import endpoint, make  # noqa: E402
from sdn.policy import block_spec  # noqa: E402
from sdn.portwatch import PortWatch, with_port  # noqa: E402

KNOWN = ["00:00:00:00:00:01", "00:00:00:00:00:04"]
SEG = endpoint(None, None, None, None)


def fake(i):
    return f"02:00:00:00:{i // 256:02x}:{i % 256:02x}"


def seg_alert(attack="mac_flood", attacker=SEG):
    return make("alert", ts=1763357400.0, alert_id="rule-1", detector="rule", source="x",
                attack=attack, score=1.0, attacker=attacker, victim=None,
                feature_ts=1763357400.0, win=1, summary="", evidence={})


class TestPortWatch(unittest.TestCase):
    def test_finds_flood_port(self):
        w = PortWatch(KNOWN)
        for i in range(50):
            w.seen(100.0 + i * 0.01, 1, 4, fake(i))
        self.assertEqual(w.suspect(101.0), 4)

    def test_known_hosts_ignored(self):
        w = PortWatch(KNOWN)
        for i in range(50):
            w.seen(100.0, 1, 1, KNOWN[0])
        self.assertIsNone(w.suspect(101.0))

    def test_too_few_macs(self):
        w = PortWatch(KNOWN)
        for i in range(5):
            w.seen(100.0, 1, 4, fake(i))
        self.assertIsNone(w.suspect(101.0))

    def test_old_events_ignored(self):
        w = PortWatch(KNOWN, lookback=10)
        for i in range(50):
            w.seen(50.0, 1, 4, fake(i))
        self.assertIsNone(w.suspect(101.0))

    def test_ambiguous_ports_not_blocked(self):
        w = PortWatch(KNOWN)
        for i in range(30):
            w.seen(100.0, 1, 3, fake(i))
            w.seen(100.0, 1, 4, fake(100 + i))
        self.assertIsNone(w.suspect(101.0))

    def test_other_switch_ignored(self):
        w = PortWatch(KNOWN)
        for i in range(50):
            w.seen(100.0, 2, 4, fake(i))
        self.assertIsNone(w.suspect(101.0, dpid=1))

    # ── DHCP 고갈 포트 판별: 한 번 쓰고 버린 MAC만 근거로 ─────────────
    def test_slow_starvation_found_after_macs_are_abandoned(self):
        w = PortWatch(KNOWN)
        for i in range(8):                       # 초당 1개, MAC은 매번 새것
            w.seen_dhcp(100.0 + i, 1, 4, fake(i))
        self.assertIsNone(w.suspect_dhcp(102.0))
        self.assertEqual(w.suspect_dhcp(108.1), 4)

    def test_fast_starvation_found_at_once(self):
        w = PortWatch(KNOWN)
        for i in range(25):                      # 초당 20개
            w.seen_dhcp(100.0 + i * 0.05, 1, 4, fake(i))
        self.assertEqual(w.suspect_dhcp(101.3), 4)

    def test_real_clients_joining_together_are_never_suspected(self):
        w = PortWatch(KNOWN)
        for i in range(10):                      # 정상 기기 10대: 4±1초 뒤 같은 MAC으로 재요청
            w.seen(100.0 + i * 0.08, 1, 2, fake(i))
            w.seen_dhcp(100.0 + i * 0.08, 1, 2, fake(i))
        for t in (100.9, 102.0, 102.9):
            self.assertIsNone(w.suspect_dhcp(t))
            self.assertIsNone(w.suspect(t, skip_dhcp=True))
        for i in range(10):
            w.seen_dhcp(103.1 + i * 0.2, 1, 2, fake(i))
        for t in range(103, 130):
            self.assertIsNone(w.suspect_dhcp(float(t)))
            self.assertIsNone(w.suspect(float(t)))

    def test_attack_port_found_while_clients_join_elsewhere(self):
        w = PortWatch(KNOWN)
        for i in range(6):
            w.seen_dhcp(100.0 + i * 0.1, 1, 2, fake(500 + i))
            w.seen_dhcp(104.0 + i * 0.1, 1, 2, fake(500 + i))
        for i in range(10):
            w.seen_dhcp(100.0 + i, 1, 4, fake(i))
        self.assertEqual(w.suspect_dhcp(109.0), 4)

    def test_one_or_two_vanished_devices_are_not_enough(self):
        w = PortWatch(KNOWN)
        w.seen_dhcp(100.0, 1, 2, fake(1))
        w.seen_dhcp(100.5, 1, 2, fake(2))
        self.assertIsNone(w.suspect_dhcp(108.0))

    def test_known_limit_many_devices_at_once_look_like_starvation(self):
        # 한계 기록: 한 포트에서 20대 이상이 10초 안에 처음 요청하면 재요청 전에 막힌다
        w = PortWatch(KNOWN)
        for i in range(20):
            w.seen_dhcp(100.0 + i * 0.04, 1, 2, fake(i))
        self.assertEqual(w.suspect_dhcp(101.0), 2)

    def test_evasion_two_messages_per_mac_still_caught(self):
        # 회피: 20개의 서로 다른 MAC이 각각 DISCOVER를 2개씩(n=2) 보낸다. "한 번만 보낸 MAC" 기준은
        # 피하지만, 10초 안에 처음 DHCP를 보낸 새 MAC이 20개라 서로 다른 MAC 기준에 걸린다.
        w = PortWatch(KNOWN)
        for i in range(20):
            w.seen_dhcp(100.0 + i * 0.05, 1, 4, fake(i))
            w.seen_dhcp(100.2 + i * 0.05, 1, 4, fake(i))
        self.assertEqual(w.suspect_dhcp(101.5), 4)

    def test_evasion_does_not_flag_a_dozen_real_devices(self):
        # 정상: 12대가 각각 2번씩 요청(재전송 포함)해도 20대 미만이라 막지 않는다
        w = PortWatch(KNOWN)
        for i in range(12):
            w.seen_dhcp(100.0 + i * 0.1, 1, 2, fake(i))
            w.seen_dhcp(104.0 + i * 0.1, 1, 2, fake(i))
        for tnow in (105.0, 110.0, 115.0):
            self.assertIsNone(w.suspect_dhcp(float(tnow)))

    def test_mac_flood_still_found_when_it_uses_no_dhcp(self):
        w = PortWatch(KNOWN)
        for i in range(12):
            w.seen(100.0, 1, 4, fake(i))
        self.assertEqual(w.suspect(101.0, skip_dhcp=True), 4)


class TestWithPort(unittest.TestCase):
    def test_fill_makes_blockable(self):
        a = seg_alert()
        self.assertIsNone(block_spec(a))
        s = block_spec(with_port(a, 4))
        self.assertEqual((s["match"], s["port"], s["dpid"]), ("port", 4, 1))

    def test_none_port_unchanged(self):
        a = seg_alert("dhcp_starve")
        self.assertIs(with_port(a, None), a)

    def test_existing_mac_or_port_kept(self):
        a = seg_alert(attacker=endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4))
        self.assertIs(with_port(a, 3), a)
        b = seg_alert(attacker=endpoint(None, None, "s1", 2))
        self.assertIs(with_port(b, 3), b)


if __name__ == "__main__":
    unittest.main()
