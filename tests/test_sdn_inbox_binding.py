"""inbox tell() 회귀 + BindingTable / pre_drop 정책 검증."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sdn.binding import BindingTable  # noqa: E402
from sdn.inbox import read_new_records  # noqa: E402
from sdn.policy import is_allowlisted, make_pre_drop_action  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
