"""inbox tell() 회귀 + BindingTable / pre_drop 정책 검증."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sdn.binding import BindingTable, normalize_chaddr  # noqa: E402
from sdn.compare_modes import render_md, summarize  # noqa: E402
from sdn.inbox import read_new_records  # noqa: E402
from sdn.policy import (  # noqa: E402
    BlockDeduper, is_allowlisted, make_pre_drop_action, make_unblock_action,
)
from common.records import endpoint, make, write  # noqa: E402


class TestInboxRead(unittest.TestCase):
    def test_readline_allows_tell_unlike_iterator(self):
        """회귀: for line in fh 중 tell()은 OSError — read_new_records는 통과해야 함."""
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "inbox.jsonl"
            lines = [
                json.dumps({"type": "alert", "alert_id": "a1"}),
                json.dumps({"type": "alert", "alert_id": "a2"}),
            ]
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")
            off, recs = read_new_records(p, 0)
            self.assertEqual(len(recs), 2)
            self.assertEqual(recs[0]["alert_id"], "a1")
            self.assertEqual(off, p.stat().st_size)

    def test_partial_last_line_held_back(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "inbox.jsonl"
            p.write_text('{"type":"alert","alert_id":"a1"}\n{"type":"al', encoding="utf-8")
            off, recs = read_new_records(p, 0)
            self.assertEqual([r["alert_id"] for r in recs], ["a1"])
            # 부분 줄은 offset에 포함되지 않음
            with open(p, "a", encoding="utf-8") as fh:
                fh.write('ert","alert_id":"a2"}\n')
            off2, recs2 = read_new_records(p, off)
            self.assertEqual([r["alert_id"] for r in recs2], ["a2"])
            self.assertEqual(off2, p.stat().st_size)

    def test_iterator_tell_still_raises(self):
        """버그가 재현되는 환경인지 문서화(파이썬 동작 확인)."""
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "f.jsonl"
            p.write_text("a\nb\n", encoding="utf-8")
            with open(p, encoding="utf-8") as fh:
                with self.assertRaises(OSError):
                    for _line in fh:
                        fh.tell()


class TestBinding(unittest.TestCase):
    def test_dhcp_ack_then_arp_conflict(self):
        t = BindingTable(legit_dhcp={"00:00:00:00:00:fd"})
        self.assertIsNotNone(t.learn_dhcp_ack(
            "10.0.0.1", "00:00:00:00:00:01", 1,
            server_mac="00:00:00:00:00:fd"))
        self.assertEqual(t.observe_arp_reply("10.0.0.1", "00:00:00:00:00:04", 4),
                         "conflict")

    def test_rogue_dhcp_ignored(self):
        t = BindingTable(legit_dhcp={"00:00:00:00:00:fd"})
        self.assertIsNone(t.learn_dhcp_ack(
            "10.0.0.9", "00:00:00:00:00:99", 4,
            server_mac="00:00:00:00:00:04"))

    def test_first_arp_learns(self):
        t = BindingTable()
        self.assertEqual(t.observe_arp_reply("10.0.0.2", "00:00:00:00:00:02", 2),
                         "learn")
        self.assertEqual(t.observe_arp_reply("10.0.0.2", "00:00:00:00:00:02", 2),
                         "ok")


class TestPreDropAction(unittest.TestCase):
    def test_make_pre_drop(self):
        a = make_pre_drop_action(
            ip="10.0.0.1", mac="00:00:00:00:00:04", port=4,
            bound_mac="00:00:00:00:00:01", ok=True, install_ms=1.0, ts=1e9)
        self.assertEqual(a["action"], "pre_drop")
        self.assertIsNone(a["alert_id"])
        self.assertEqual(a["target"]["mac"], "00:00:00:00:00:04")

    def test_allowlist(self):
        self.assertTrue(is_allowlisted("00:00:00:00:00:FE", {"00:00:00:00:00:fe"}))
        self.assertFalse(is_allowlisted("00:00:00:00:00:04", {"00:00:00:00:00:fe"}))

    def test_unblock_action(self):
        a = make_unblock_action(mac="00:00:00:00:00:04", port=None,
                                reason="recovery", ok=True, ts=1e9)
        self.assertEqual(a["action"], "unblock")
        self.assertEqual(a["target"]["mac"], "00:00:00:00:00:04")


class TestCompareModes(unittest.TestCase):
    def test_summarize_post_vs_pre(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            atk = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)
            t0 = 1_700_000_000.0
            with open(d / "alerts_rule.jsonl", "w", encoding="utf-8") as fh:
                write(fh, make(
                    "alert", ts=t0 + 100.0, alert_id="r1", detector="rule",
                    source="x", attack="arp_spoof", score=1.0, attacker=atk,
                    victim=None, feature_ts=t0 + 100.0, win=1, summary="",
                    evidence={}))
            with open(d / "actions.jsonl", "w", encoding="utf-8") as fh:
                write(fh, make_pre_drop_action(
                    ip="10.0.0.1", mac="00:00:00:00:00:04", port=4,
                    bound_mac="00:00:00:00:00:01", ts=t0 + 90.0))
                write(fh, make(
                    "action", ts=t0 + 105.0, action="block", target=atk,
                    alert_id="r1", reason="post", expires_ts=None,
                    ok=True, install_ms=1.0))
            s = summarize(d)
        self.assertEqual(s["n_pre_drop"], 1)
        self.assertEqual(s["n_block"], 1)
        self.assertAlmostEqual(s["alert_to_pre_drop_s"], -10.0)
        self.assertAlmostEqual(s["alert_to_block_s"], 5.0)
        self.assertIn("사전", render_md(s))


if __name__ == "__main__":
    unittest.main()


class TestBindingReview(unittest.TestCase):
    """PR #13 리뷰 항목: 포트 비교, 사전 등록, 해제 뒤 정리, chaddr 형식."""

    def test_same_mac_other_port_is_conflict(self):
        t = BindingTable()
        t.set_binding("10.0.0.254", "00:00:00:00:00:fe", 5)
        self.assertEqual(t.observe_arp_reply("10.0.0.254", "00:00:00:00:00:fe", 5), "ok")
        self.assertEqual(t.observe_arp_reply("10.0.0.254", "00:00:00:00:00:fe", 4), "conflict")

    def test_attacker_first_cannot_take_static_gateway(self):
        t = BindingTable()
        t.set_binding("10.0.0.254", "00:00:00:00:00:fe", 5)    # 사전 등록
        self.assertEqual(t.observe_arp_reply("10.0.0.254", "00:00:00:00:00:04", 4), "conflict")
        self.assertEqual(t.observe_arp_reply("10.0.0.254", "00:00:00:00:00:fe", 5), "ok")

    def test_dhcp_client_without_port_gets_port_from_first_arp(self):
        t = BindingTable(legit_dhcp={"00:00:00:00:00:fd"})
        b = t.learn_dhcp_ack("10.0.0.1", "00:00:00:00:00:01", None,
                             server_mac="00:00:00:00:00:fd")
        self.assertEqual((b.mac, b.port, b.source), ("00:00:00:00:00:01", None, "dhcp"))
        self.assertEqual(t.observe_arp_reply("10.0.0.1", "00:00:00:00:00:01", 1), "ok")
        self.assertEqual(t.get("10.0.0.1").port, 1)
        self.assertEqual(t.get("10.0.0.1").source, "dhcp")
        self.assertEqual(t.observe_arp_reply("10.0.0.1", "00:00:00:00:00:01", 3), "conflict")

    def test_forget_learned_keeps_trusted(self):
        t = BindingTable()
        t.set_binding("10.0.0.254", "00:00:00:00:00:fe", 5)             # static
        t.learn_dhcp_ack("10.0.0.1", "00:00:00:00:00:01", None)         # dhcp
        t.observe_arp_reply("10.0.0.2", "00:00:00:00:00:02", 2)         # arp
        gone = t.forget_learned(["10.0.0.254", "10.0.0.1", "10.0.0.2"])
        self.assertEqual(gone, ["10.0.0.2"])
        self.assertIsNotNone(t.get("10.0.0.254"))
        self.assertIsNotNone(t.get("10.0.0.1"))

    def test_normalize_chaddr(self):
        self.assertEqual(normalize_chaddr("00:00:00:00:00:04"), "00:00:00:00:00:04")
        self.assertEqual(normalize_chaddr("00:00:00:00:00:AA"), "00:00:00:00:00:aa")
        raw = bytes.fromhex("000000000004") + b"\x00" * 10
        self.assertEqual(normalize_chaddr(raw), "00:00:00:00:00:04")
        self.assertIsNone(normalize_chaddr(None))
        self.assertIsNone(normalize_chaddr("garbage"))

    def test_deduper_forget(self):
        d = BlockDeduper(window=10)
        self.assertTrue(d.allow(("pre", 1, "10.0.0.1", "aa"), 100))
        self.assertFalse(d.allow(("pre", 1, "10.0.0.1", "aa"), 101))
        self.assertEqual(d.forget(lambda k: k[3] == "aa"), 1)
        self.assertTrue(d.allow(("pre", 1, "10.0.0.1", "aa"), 102))
