"""LLM 탐지·검사기. API 없이 가짜 클라이언트로 검증한다."""

import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from llm.detect import LlmDetector, should_query  # noqa: E402
from llm.guard import check  # noqa: E402

T = 1796100000.0
HOST = {
    "v": 1, "type": "feat_host", "ts": T, "win": 1,
    "host": {"mac": "00:00:00:00:00:04", "ip": "10.0.0.4", "sw": "s1", "port": 4},
    "pkts": 12, "bytes": 800, "arp_req": 1, "arp_rep": 4, "arp_grat": 0,
    "arp_rep_unsolicited": 4, "arp_ip_claims": 2, "arp_ip_conflicts": 2,
    "dhcp_offer": 0, "dhcp_ack": 0, "dhcp_discover": 0, "tcp_syn": 0,
    "tcp_synack_in": 0, "tcp_rst_in": 0, "icmp_unreach_in": 0,
    "dst_ips": 1, "dst_ports": 0, "dns_resp": 0, "top_dst_share": 1.0, "extra": {},
}


class Fake:
    def __init__(self, payload):
        self.payload = payload
        self.calls = 0
        outer = self

        class _M:
            def create(self, **_kw):
                outer.calls += 1
                text = outer.payload if isinstance(outer.payload, str) else json.dumps(outer.payload)
                return SimpleNamespace(content=[SimpleNamespace(text=text)])

        self.messages = _M()


class TestGuard(unittest.TestCase):
    def test_accepts_block_for_feature_host(self):
        got, why = check({
            "decision": "attack", "attack": "arp_spoof", "confidence": 0.9,
            "action": "block",
            "target": {"mac": "00:00:00:00:00:04", "port": 4},
            "reason": "ARP 충돌",
        }, HOST)
        self.assertEqual(why, "")
        self.assertEqual(got["action"], "block")

    def test_rejects_gateway_block(self):
        got, why = check({
            "decision": "attack", "attack": "arp_spoof", "confidence": 0.9,
            "action": "block",
            "target": {"mac": "00:00:00:00:00:fe", "port": 5},
        }, HOST)
        self.assertIsNone(got)
        self.assertIn(why, ("infra", "target_mismatch", "invented_id"))

    def test_rejects_invented_mac(self):
        got, why = check({
            "decision": "attack", "attack": "arp_spoof", "confidence": 0.9,
            "action": "block",
            "target": {"mac": "aa:bb:cc:dd:ee:ff", "port": 4},
        }, HOST)
        self.assertIsNone(got)
        self.assertEqual(why, "invented_id")


class TestDetect(unittest.TestCase):
    def test_quiet_window_skipped(self):
        quiet = {**HOST, "pkts": 0, "arp_rep": 0, "arp_ip_conflicts": 0,
                 "arp_rep_unsolicited": 0}
        self.assertFalse(should_query(quiet))

    def test_llm_block_makes_alert(self):
        det = LlmDetector(client=Fake({
            "decision": "attack", "attack": "arp_spoof", "confidence": 0.93,
            "action": "block",
            "target": {"mac": "00:00:00:00:00:04", "port": 4},
            "reason": "게이트웨이 IP를 사칭",
        }), fallback=False)
        out = det.feed(HOST)
        self.assertEqual(out["source"], "llm")
        self.assertEqual(out["alert"]["detector"], "llm")
        self.assertEqual(out["alert"]["attack"], "arp_spoof")
        self.assertEqual(out["alert"]["attacker"]["mac"], "00:00:00:00:00:04")

    def test_failed_llm_falls_back_to_rule(self):
        det = LlmDetector(client=Fake("not-json"), fallback=True)
        out = det.feed(HOST)
        self.assertTrue(out["fallback"])
        self.assertEqual(out["alert"]["attack"], "arp_spoof")
        self.assertEqual(out["alert"]["detector"], "rule")

    def test_unblock_command(self):
        det = LlmDetector(client=Fake({
            "decision": "normal", "attack": None, "confidence": 0.8,
            "action": "unblock",
            "target": {"mac": "00:00:00:00:00:04", "port": 4},
            "reason": "정상으로 회복",
        }), fallback=False)
        out = det.feed(HOST)
        self.assertEqual(out["unblock"]["cmd"], "unblock")
        self.assertEqual(out["unblock"]["mac"], "00:00:00:00:00:04")


if __name__ == "__main__":
    unittest.main()
