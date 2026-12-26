"""LLM 탐지·검사기. API 없이 가짜 클라이언트로 검증한다."""

import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from llm.detect import (  # noqa: E402
    LlmDetector, feature_payload, queue_priority, should_query, suspicion_score,
)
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
NORMAL = {
    **HOST, "pkts": 10, "arp_req": 2, "arp_rep": 2, "arp_rep_unsolicited": 0,
    "arp_ip_claims": 1, "arp_ip_conflicts": 0, "tcp_syn": 1, "dst_ports": 1,
}


class Fake:
    def __init__(self, payload):
        self.payload = payload
        self.calls = 0
        self.last_kw = None
        outer = self

        class _M:
            def create(self, **kw):
                outer.calls += 1
                outer.last_kw = kw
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

    def test_normal_arp_is_not_queried(self):
        self.assertFalse(should_query(NORMAL))
        self.assertEqual(suspicion_score(NORMAL), 0)

    def test_conflict_window_is_queried(self):
        self.assertTrue(should_query(HOST))
        self.assertGreater(suspicion_score(HOST), suspicion_score({
            **HOST, "arp_ip_conflicts": 0, "arp_rep_unsolicited": 5, "win": 5,
        }))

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

    def test_repeated_llm_alert_is_sent_once_per_10s(self):
        det = LlmDetector(client=Fake({
            "decision": "attack", "attack": "arp_spoof", "confidence": 0.93,
            "action": "block", "target": {"mac": "00:00:00:00:00:04", "port": 4},
            "reason": "게이트웨이 IP를 사칭",
        }), fallback=False)
        got = [bool(det.feed({**HOST, "ts": HOST["ts"] + dt})["alert"]) for dt in (0, 3, 6, 11)]
        self.assertEqual(got, [True, False, False, True])

    def test_failed_llm_falls_back_to_rule(self):
        det = LlmDetector(client=Fake("not-json"), fallback=True)
        out = det.feed(HOST)
        self.assertTrue(out["fallback"])
        self.assertEqual(out["alert"]["attack"], "arp_spoof")
        self.assertEqual(out["alert"]["detector"], "rule")

    def test_llm_normal_on_attack_window_falls_back(self):
        det = LlmDetector(client=Fake({
            "decision": "normal", "attack": None, "confidence": 0.8,
            "action": "hold",
            "target": {"mac": "00:00:00:00:00:04", "port": 4},
            "reason": "정상으로 보임",
        }), fallback=True)
        out = det.feed(HOST)
        self.assertTrue(out["fallback"])
        self.assertEqual(out["alert"]["attack"], "arp_spoof")
        self.assertIsNone(out["unblock"])

    def test_unblock_rejected_while_attack_signals_remain(self):
        det = LlmDetector(client=Fake({
            "decision": "normal", "attack": None, "confidence": 0.8,
            "action": "unblock",
            "target": {"mac": "00:00:00:00:00:04", "port": 4},
            "reason": "정상으로 회복",
        }), fallback=True)
        out = det.feed(HOST)
        self.assertIsNone(out["unblock"])
        self.assertTrue(out["fallback"])
        self.assertEqual(out["alert"]["attack"], "arp_spoof")

    def test_unblock_allowed_on_watched_normal_window(self):
        fake = Fake({
            "decision": "normal", "attack": None, "confidence": 0.8,
            "action": "unblock",
            "target": {"mac": "00:00:00:00:00:04", "port": 4},
            "reason": "정상으로 회복",
        })
        det = LlmDetector(client=fake, fallback=False)
        skipped = det.feed(NORMAL)
        self.assertEqual(skipped["source"], "skip")
        self.assertEqual(fake.calls, 0)
        out = det.feed(NORMAL, watch_macs={"00:00:00:00:00:04"})
        self.assertEqual(out["unblock"]["cmd"], "unblock")
        self.assertEqual(out["unblock"]["mac"], "00:00:00:00:00:04")
        sent = json.loads(fake.last_kw["messages"][0]["content"])
        self.assertTrue(sent["currently_blocked"])

    def test_payload_marks_unblocked_host(self):
        payload = feature_payload(NORMAL, currently_blocked=False)
        self.assertFalse(payload["currently_blocked"])
        self.assertNotIn("extra", payload)

    def test_recovery_window_outranks_dns_noise(self):
        gw = {"mac": "00:00:00:00:00:fe", "ip": "10.0.0.254", "sw": "s1", "port": 5}
        dns = {**NORMAL, "host": gw, "dns_resp": 3, "pkts": 8}
        self.assertGreater(queue_priority(NORMAL, watched=True), suspicion_score(dns))
        # 게이트웨이가 아닌 호스트의 DNS 응답은 잡음이 아니라 공격 의심
        self.assertGreater(suspicion_score({**dns, "host": NORMAL["host"]}),
                           queue_priority(NORMAL, watched=True))
        self.assertGreater(suspicion_score(HOST), queue_priority(NORMAL, watched=True))
        self.assertEqual(queue_priority(NORMAL, watched=False), 0)

    def test_unblock_ignored_when_target_is_not_blocked(self):
        dns = {**NORMAL, "dns_resp": 3, "pkts": 8, "ts": T + 3}
        fake = Fake({
            "decision": "normal", "attack": None, "confidence": 0.8,
            "action": "unblock",
            "target": {"mac": "00:00:00:00:00:04", "port": 4},
            "reason": "정상으로 보임",
        })
        det = LlmDetector(client=fake, fallback=False)
        out = det.feed(dns)
        self.assertEqual(fake.calls, 1)
        self.assertIsNone(out["unblock"])
        sent = json.loads(fake.last_kw["messages"][0]["content"])
        self.assertFalse(sent["currently_blocked"])


class TestFairInput(unittest.TestCase):
    """정답 힌트가 없고, 구간 공격도 LLM이 직접 판정할 수 있어야 한다."""

    @staticmethod
    def seg(ts=1798290000.0, win=5, **kw):
        from common.records import make
        return make("feat_seg", ts=ts, win=win, sw=None, port=None, **kw)

    def test_payload_does_not_name_the_attacker(self):
        from llm.detect import SYSTEM, feature_payload
        text = str(feature_payload(self.seg(new_src_macs=5)))
        self.assertNotIn("attacker", text)
        self.assertNotIn("00:00:00:00:00:04", SYSTEM)

    def test_segment_block_without_target_is_accepted(self):
        from llm.guard import check
        d = {"decision": "attack", "attack": "mac_flood", "confidence": 0.9, "action": "block",
             "target": {"mac": None, "port": None}, "reason": "x"}
        self.assertIsNotNone(check(d, self.seg(new_src_macs=300))[0])
        self.assertEqual(check({**d, "attack": "port_scan"}, self.seg(new_src_macs=300))[1], "no_target")

    def test_slow_starvation_reaches_the_llm_with_history(self):
        from llm.detect import LlmDetector, should_query
        det = LlmDetector(client=object())
        for i in range(3):
            det.remember(self.seg(ts=1798290000.0 + 5 * i, dhcp_chaddrs=5, dhcp_discover=5))
        now = self.seg(ts=1798290015.0, dhcp_chaddrs=5, dhcp_discover=5)
        self.assertTrue(should_query(now))
        self.assertEqual([h["sec_ago"] for h in det.history(now)], [15.0, 10.0, 5.0])

    def test_slow_scan_is_asked_after_ports_add_up(self):
        from common.records import endpoint
        from llm.detect import LlmDetector, should_query
        det = LlmDetector(client=object())
        asked = []
        for i in range(4):
            ports = list(range(1 + 5 * i, 6 + 5 * i))
            rec = {**HOST, "ts": 1798290000.0 + 5 * i, "win": 5, "arp_ip_conflicts": 0,
                   "arp_rep_unsolicited": 0, "tcp_syn": 5, "dst_ports": 5, "dst_port_values": ports,
                   "host": endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)}
            asked.append(should_query(det.remember(rec)))
        self.assertEqual(asked, [False, True, True, True])

    def test_gateway_dns_answers_do_not_use_quota(self):
        from llm.detect import should_query
        gw = {"mac": "00:00:00:00:00:fe", "ip": "10.0.0.254", "sw": "s1", "port": 5}
        self.assertFalse(should_query({**NORMAL, "host": gw, "dns_resp": 3, "pkts": 8}))


class TestRateLimiter(unittest.TestCase):
    def test_rolling_minute(self):
        from llm.client import RateLimiter
        lim = RateLimiter(2)
        lim.note(0.0)
        lim.note(1.0)
        self.assertFalse(lim.ready(59.0))
        self.assertTrue(lim.ready(60.5))
        self.assertTrue(RateLimiter(0).ready(0.0))


if __name__ == "__main__":
    unittest.main()
