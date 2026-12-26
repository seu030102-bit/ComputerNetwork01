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

    def test_two_distinct_dhcp_discover_macs_identify_port(self):
        w = PortWatch(KNOWN)
        w.seen_dhcp_discover(100.0, 1, 4, fake(1))
        w.seen_dhcp_discover(101.0, 1, 4, fake(2))
        self.assertEqual(w.suspect_dhcp(101.0), 4)
        # The faster DHCP-specific signal does not relax generic port watching.
        self.assertIsNone(w.suspect(101.0))

    def test_dhcp_retransmit_same_mac_does_not_identify_port(self):
        w = PortWatch(KNOWN)
        w.seen_dhcp_discover(100.0, 1, 4, fake(1))
        w.seen_dhcp_discover(101.0, 1, 4, fake(1))
        self.assertIsNone(w.suspect_dhcp(101.0))

    def test_dhcp_discover_mac_spread_across_ports_does_not_identify_port(self):
        w = PortWatch(KNOWN)
        w.seen_dhcp_discover(100.0, 1, 3, fake(1))
        w.seen_dhcp_discover(101.0, 1, 4, fake(2))
        self.assertIsNone(w.suspect_dhcp(101.0))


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
