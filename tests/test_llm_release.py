"""LLM 차단 해제의 최종 검사와 실시간 캡처 시작 경합 (API·Mininet 없이)."""
import errno
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from capture import live  # noqa: E402
from llm.release import ReleaseGuard, attack_signal  # noqa: E402

ATT = "00:00:00:00:00:04"
DHCP = "00:00:00:00:00:fd"
UB = {"cmd": "unblock", "mac": ATT, "port": 4}
T = 1000.0


def host(ts=T, mac=ATT, port=4, win=1, **kw):
    return {"type": "feat_host", "ts": ts, "win": win, "host": {"mac": mac, "port": port}, "pkts": 3, **kw}


def seg(ts=T, win=1, port=None, **kw):
    return {"type": "feat_seg", "ts": ts, "win": win, "port": port, "pkts": 50, **kw}


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.g = ReleaseGuard(quiet=10, legit_dhcp={DHCP})

    def test_flood_with_forged_macs_holds_quiet_real_mac(self):
        # 2026-12-26 실측 사례: 공격자의 진짜 MAC 창은 조용하지만 위조 MAC 플러딩이 계속됨
        self.g.observe(seg(T, new_src_macs=21))
        self.assertIn("new_src_macs", self.g.why_refused(UB, host(T + 1), T + 1.4))

    def test_release_allowed_after_quiet_period(self):
        self.g.observe(host(T, arp_ip_conflicts=1))
        self.assertIsNotNone(self.g.why_refused(UB, host(T + 9), T + 9.4))
        self.assertIsNone(self.g.why_refused(UB, host(T + 11), T + 11.4))

    def test_stale_window_is_refused(self):
        self.assertIn("전 창", self.g.why_refused(UB, host(T), T + 20))

    def test_just_blocked_is_refused_and_reblock_restarts(self):
        self.g.note_blocked({ATT}, set(), T)
        self.assertIn("막은 지", self.g.why_refused(UB, host(T + 1), T + 1.2))
        self.g.note_blocked({ATT}, set(), T + 11)
        self.assertIsNone(self.g.why_refused(UB, host(T + 11), T + 11.2))
        self.g.note_blocked(set(), set(), T + 12)
        self.g.note_blocked({ATT}, set(), T + 13)
        self.assertIsNotNone(self.g.why_refused(UB, host(T + 14), T + 14.2))

    def test_other_host_signal_does_not_hold(self):
        self.g.observe(host(T, mac="00:00:00:00:00:05", port=7, tcp_syn=50))
        self.assertIsNone(self.g.why_refused(UB, host(T + 1), T + 1.4))

    def test_normal_traffic_is_not_a_signal(self):
        # 정상 대조 6회(약 59분)의 최댓값
        self.assertIsNone(attack_signal(host(tcp_syn=6, dst_ports=11), {DHCP}))
        self.assertIsNone(attack_signal(host(win=5, tcp_syn=16, dst_ports=26), {DHCP}))
        self.assertIsNone(attack_signal(seg(new_src_macs=1), {DHCP}))
        self.assertIsNone(attack_signal(host(mac=DHCP, port=6, dhcp_offer=3), {DHCP}))
        self.assertEqual(attack_signal(host(dhcp_offer=1), {DHCP}), "dhcp_server_msg")


class CaptureStartTest(unittest.TestCase):
    """mon0이 켜지기 전에 붙으면 ENETDOWN이 한 번 온다. 그래도 계속 읽어야 한다."""

    def read(self, exc, exists):
        cap = live.LiveCapture("mon0", Path(tempfile.mkdtemp()), 0.3, None)
        stop, got = threading.Event(), []

        class Sock:
            calls = 0

            def recvmsg(self, *_):
                Sock.calls += 1
                if Sock.calls == 1:
                    raise exc
                stop.set()
                return b"x" * 60, [], 0, None

        cap.sock = Sock()
        cap.on_packet = lambda ts, data: got.append(data)
        with mock.patch.object(live, "iface_exists", return_value=exists):
            cap._reader(stop)
        return len(got)

    def test_keeps_reading_after_netdown(self):
        self.assertEqual(self.read(OSError(errno.ENETDOWN, "down"), True), 1)

    def test_stops_when_iface_is_gone(self):
        self.assertEqual(self.read(OSError(errno.ENETDOWN, "down"), False), 0)
        self.assertEqual(self.read(OSError(errno.ENODEV, "gone"), True), 0)


if __name__ == "__main__":
    unittest.main()
