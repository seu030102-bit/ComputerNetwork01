"""rules/detect.py 규칙 판정 검증 (Mininet 불필요, 표준 라이브러리만)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "rules"))

from common.records import endpoint, make, read, write  # noqa: E402
import detect  # noqa: E402

T = 1763357400.0
ATK = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)
H1 = endpoint("00:00:00:00:00:01", "10.0.0.1", "s1", 1)
DHCP = endpoint("00:00:00:00:00:fd", "10.0.0.253", "s1", 6)
LEGIT = {DHCP["mac"]}


def host(ep=ATK, ts=T, win=1, **kw):
    return make("feat_host", ts=ts, win=win, host=ep, **kw)


def seg(ts=T, win=1, port=4, **kw):
    return make("feat_seg", ts=ts, win=win, sw="s1", port=port, **kw)


def host_attack(rec, legit=LEGIT):
    a = detect._host_alert(rec, legit, detect.Deduper())
    return a and a["attack"]


def seg_attack(rec):
    a = detect._seg_alert(rec, detect.Deduper())
    return a and a["attack"]


class TestHostRules(unittest.TestCase):
    def test_normal_peak_is_quiet(self):
        # w11 정상 구간의 최댓값 근처: 어떤 규칙에도 걸리면 안 됨
        self.assertIsNone(host_attack(host(dst_ports=24, tcp_syn=16, dst_ips=3)))

    def test_arp_conflict(self):
        self.assertEqual(host_attack(host(arp_ip_conflicts=1)), "arp_spoof")

    def test_arp_unsolicited_needs_5s_window(self):
        self.assertIsNone(host_attack(host(win=1, arp_rep_unsolicited=9)))
        self.assertEqual(host_attack(host(win=5, arp_rep_unsolicited=5)), "arp_spoof")

    def test_dhcp_rogue_from_unknown_server(self):
        self.assertEqual(host_attack(host(dhcp_offer=3)), "dhcp_rogue")

    def test_dhcp_offer_from_legit_server_is_quiet(self):
        self.assertIsNone(host_attack(host(ep=DHCP, dhcp_offer=6, dhcp_ack=6)))

    def test_real_browsing_spread_over_many_servers_is_quiet(self):
        # 실제 사용자 캡처(부록 P)의 오탐 창: 연결이 서버 수십 곳에 몇 개씩 흩어져 있다
        self.assertIsNone(host_attack(host(dst_ips=28, dst_ports=3, tcp_syn=33)))
        self.assertIsNone(host_attack(host(win=5, dst_ips=59, dst_ports=3, tcp_syn=39)))
        self.assertIsNone(host_attack(host(win=5, dst_ips=54, dst_ports=3, tcp_syn=93, http_req=40)))
        self.assertIsNone(host_attack(host(win=5, dst_ips=65, dst_ports=41, tcp_syn=23)))   # P2P

    def test_floods_on_few_targets_still_detected(self):
        # 실험 공격 창은 대상 1~3곳: 목적지 한 곳당 5개 이상이면 그대로 잡는다
        self.assertEqual(host_attack(host(dst_ips=1, dst_ports=1, tcp_syn=25)), "syn_flood")
        self.assertEqual(host_attack(host(win=5, dst_ips=3, dst_ports=1, tcp_syn=18)), "syn_flood")
        self.assertEqual(host_attack(host(win=5, dst_ips=1, dst_ports=1, tcp_syn=18, http_req=18)), "http_flood")
        self.assertEqual(host_attack(host(dst_ips=1, dst_ports=303, tcp_syn=303)), "port_scan")

    def test_completed_connections_are_not_syn_flood(self):
        # 실제 브라우저(부록 P): 한 서버에 5초 동안 SYN 22개, 대부분 연결이 맺어짐
        self.assertIsNone(host_attack(host(win=5, dst_ips=3, dst_ports=1, tcp_syn=22, tcp_handshakes=20)))
        self.assertEqual(host_attack(host(win=5, dst_ips=3, dst_ports=1, tcp_syn=22, tcp_handshakes=0)),
                         "syn_flood")
        # 옛 기록(tcp_handshakes 없음)은 예전처럼 SYN 전부를 센다
        self.assertEqual(host_attack(host(dst_ips=1, dst_ports=1, tcp_syn=25)), "syn_flood")

    def test_keepalive_requests_are_not_slow_http_flood(self):
        # 연결 하나로 5초에 요청 30개(브라우저) → 아님. 요청마다 새 연결(저속 플러드) → 경보
        self.assertIsNone(host_attack(host(win=5, dst_ips=4, dst_ports=2, tcp_syn=1, http_req=30)))
        self.assertEqual(host_attack(host(win=5, dst_ips=1, dst_ports=1, tcp_syn=20, http_req=20)),
                         "http_flood")
        # 1초 기준은 연결과 무관
        self.assertEqual(host_attack(host(win=1, dst_ips=1, dst_ports=1, tcp_syn=1, http_req=25)),
                         "http_flood")

    def test_own_address_announcements_are_not_arp_spoof(self):
        self.assertIsNone(host_attack(host(win=5, arp_rep=12, arp_rep_unsolicited=9,
                                           arp_rep_unsolicited_own=9)))
        self.assertEqual(host_attack(host(win=5, arp_rep=9, arp_rep_unsolicited=9)), "arp_spoof")

    def test_port_scan(self):
        self.assertEqual(host_attack(host(dst_ports=1000, tcp_syn=2000)), "port_scan")

    def test_syn_flood_victim_is_not_scanner(self):
        # SYN flood 중 h1이 RST로 여러 포트에 응답하는 패턴(w11 실측)
        self.assertIsNone(host_attack(host(ep=H1, dst_ports=56, tcp_syn=6)))

    def test_syn_flood(self):
        self.assertEqual(host_attack(host(tcp_syn=30, dst_ports=1)), "syn_flood")

    def test_many_ports_is_scan_not_flood(self):
        self.assertEqual(host_attack(host(tcp_syn=30, dst_ports=100)), "port_scan")

    def test_slow_port_scan_accumulates_unique_ports_across_one_second_windows(self):
        state = detect.SlowRuleState(window=60, unique_ports=40, min_syn=35)
        dd = detect.Deduper()
        alerts = []
        for port in range(1, 41):
            rec = host(ts=T + port, win=1, dst_ports=1, tcp_syn=1,
                       dst_port_values=[port])
            alert = detect._host_alert(rec, LEGIT, dd, state)
            if alert:
                alerts.append(alert)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attack"], "port_scan")
        self.assertEqual(alerts[0]["source"], "port_scan_slow")
        self.assertEqual(alerts[0]["evidence"]["rolling_unique_dst_ports"], 40)

    def test_slow_port_scan_requires_distinct_ports(self):
        state = detect.SlowRuleState(window=60, unique_ports=40, min_syn=35)
        dd = detect.Deduper()
        for second in range(1, 61):
            rec = host(ts=T + second, win=1, dst_ports=1, tcp_syn=1,
                       dst_port_values=[443])
            self.assertIsNone(detect._host_alert(rec, LEGIT, dd, state))

    def test_slow_arp_spoof_accumulates_unsolicited_replies(self):
        state = detect.SlowRuleState(arp_window=30, arp_replies=5)
        dd = detect.Deduper()
        alerts = []
        for n in range(1, 6):
            rec = host(ts=T + 5 * n, win=5, arp_rep_unsolicited=1)
            alert = detect._host_alert(rec, LEGIT, dd, state)
            if alert:
                alerts.append(alert)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attack"], "arp_spoof")
        self.assertEqual(alerts[0]["source"], "arp_unsolicited_slow")


class TestSegRules(unittest.TestCase):
    def test_mac_flood(self):
        self.assertEqual(seg_attack(seg(new_src_macs=20, src_macs=20)), "mac_flood")

    def test_dhcp_starve_by_discover(self):
        self.assertEqual(seg_attack(seg(dhcp_discover=20)), "dhcp_starve")

    def test_dhcp_starve_suppressed_does_not_become_mac_flood(self):
        # 12/7 재현: 10초 중복 억제 중인 dhcp_starve 창이 mac_flood 경보로 새면 오탐
        dd = detect.Deduper()
        rec = seg(dhcp_discover=30, dhcp_chaddrs=11, new_src_macs=17, src_macs=17)
        self.assertEqual(detect._seg_alert(rec, dd)["attack"], "dhcp_starve")
        later = {**rec, "ts": rec["ts"] + 5}
        self.assertIsNone(detect._seg_alert(later, dd))
        # 10초 뒤에는 다시 dhcp_starve로 경보
        much_later = {**rec, "ts": rec["ts"] + 11}
        self.assertEqual(detect._seg_alert(much_later, dd)["attack"], "dhcp_starve")

    def test_dhcp_starve_wins_over_mac_flood(self):
        # 가짜 chaddr DISCOVER는 새 MAC도 늘리므로 고갈로 판정해야 함
        rec = seg(dhcp_discover=27, dhcp_chaddrs=9, new_src_macs=20)
        self.assertEqual(seg_attack(rec), "dhcp_starve")

    def test_slow_mac_flood_uses_5s_unique_mac_threshold(self):
        self.assertIsNone(seg_attack(seg(win=5, new_src_macs=39)))
        self.assertEqual(seg_attack(seg(win=5, new_src_macs=40)), "mac_flood")
        # DHCP 고갈의 새 MAC은 5초 창에서 mac_flood로 세지 않는다 (공격 종류가 틀린 경보 방지)
        self.assertIsNone(seg_attack(seg(win=5, new_src_macs=95, dhcp_chaddrs=95)))
        self.assertEqual(seg_attack(seg(win=5, new_src_macs=95, dhcp_chaddrs=20)), "mac_flood")

    def test_slow_syn_flood_is_visible_in_5s_window(self):
        alert = detect._host_alert(host(win=5, tcp_syn=18, dst_ports=1), LEGIT,
                                   detect.Deduper())
        self.assertEqual(alert["attack"], "syn_flood")
        self.assertEqual(alert["source"], "syn_flood_slow")

    def test_slow_syn_flood_threshold_is_5s_only_and_quiet_below_threshold(self):
        self.assertIsNone(detect._host_alert(
            host(win=1, tcp_syn=18, dst_ports=1), LEGIT, detect.Deduper()))
        self.assertIsNone(detect._host_alert(
            host(win=5, tcp_syn=17, dst_ports=1), LEGIT, detect.Deduper()))

    def test_seg_alert_has_port_but_no_mac(self):
        a = detect._seg_alert(seg(new_src_macs=20), detect.Deduper())
        self.assertIsNone(a["attacker"]["mac"])
        self.assertEqual(a["attacker"]["port"], 4)


class TestDedup(unittest.TestCase):
    def test_same_attacker_within_10s_once(self):
        d = detect.Deduper()
        first = detect._host_alert(host(ts=T, arp_ip_conflicts=1), LEGIT, d)
        again = detect._host_alert(host(ts=T + 5, arp_ip_conflicts=1), LEGIT, d)
        later = detect._host_alert(host(ts=T + 11, arp_ip_conflicts=1), LEGIT, d)
        self.assertIsNotNone(first)
        self.assertIsNone(again)
        self.assertIsNotNone(later)


class TestDetectRun(unittest.TestCase):
    def test_reads_meta_dhcp_servers(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "meta.json").write_text(
                json.dumps({"v": 1, "dhcp_servers": [DHCP["mac"]]}), encoding="utf-8")
            with open(d / "features_1s.jsonl", "w", encoding="utf-8") as fh:
                write(fh, host(ep=DHCP, dhcp_offer=5))
                write(fh, host(ts=T + 1, dhcp_offer=5))
            detect.detect(d)
            alerts = list(read(d / "alerts_rule.jsonl"))
        self.assertEqual([a["attack"] for a in alerts], ["dhcp_rogue"])
        self.assertEqual(alerts[0]["attacker"]["mac"], ATK["mac"])


GW = endpoint("00:00:00:00:00:fe", "10.0.0.254", "s1", 5)


class TestWebRules(unittest.TestCase):
    def web(self, rec, dns=(GW["mac"],)):
        a = detect._host_alert(rec, LEGIT, detect.Deduper(), legit_dns=set(dns))
        return a and a["attack"]

    def test_dns_response_from_non_server(self):
        self.assertEqual(self.web(host(dns_resp=1)), "dns_spoof")

    def test_dns_response_from_server_is_quiet(self):
        self.assertIsNone(self.web(host(ep=GW, dns_resp=30)))

    def test_unknown_dns_server_list_disables_rule(self):
        self.assertIsNone(host_attack(host(dns_resp=5)))

    def test_http_flood_is_not_syn_flood(self):
        self.assertEqual(self.web(host(http_req=50, tcp_syn=50, dst_ports=1)), "http_flood")

    def test_http_flood_stays_one_type_while_deduped(self):
        d = detect.Deduper()
        got = [detect._host_alert(host(ts=T + i, http_req=50, tcp_syn=52, dst_ports=1), LEGIT, d,
                                  legit_dns=set()) for i in range(5)]
        self.assertEqual([a["attack"] for a in got if a], ["http_flood"])

    def test_syn_retries_after_http_block_are_not_a_second_attack(self):
        d = detect.Deduper()
        got = [detect._host_alert(host(ts=T + i, http_req=h, tcp_syn=50, dst_ports=1), LEGIT, d,
                                  legit_dns=set()) for i, h in ((0, 50), (1, 0), (11, 0), (59, 0))]
        self.assertEqual([a["attack"] for a in got if a], ["http_flood"])

    def test_syn_flood_with_a_few_requests_is_still_syn_flood(self):
        self.assertEqual(self.web(host(http_req=3, tcp_syn=200, dst_ports=1)), "syn_flood")

    def test_slow_http_flood_uses_5s_window(self):
        self.assertIsNone(self.web(host(http_req=4, tcp_syn=4, dst_ports=1)))
        self.assertEqual(self.web(host(win=5, http_req=20, tcp_syn=20, dst_ports=1)), "http_flood")


class TestSustainedHttpFlood(unittest.TestCase):
    """HTTP 플러드는 기준을 넘은 창이 이어질 때만 (부록 R). 상태(SlowRuleState)를 넘기는 실시간·오프라인 경로."""

    def run_windows(self, recs):
        d, s = detect.Deduper(), detect.SlowRuleState()
        return [(a := detect._host_alert(r, LEGIT, d, s, legit_dns=set())) and a["attack"] for r in recs]

    def test_page_load_burst_is_not_a_flood(self):
        # 브라우저가 3초 동안 몰아 보낸 뒤 멈춤: 실제 캡처에서 가장 길었던 경우
        got = self.run_windows([host(ts=T + i, http_req=31, tcp_syn=11, dst_ips=3, dst_ports=3)
                                for i in range(3)])
        self.assertEqual(got, [None, None, None])

    def test_sustained_flood_alerts_on_fifth_window_without_syn_alert_first(self):
        got = self.run_windows([host(ts=T + i, http_req=50, tcp_syn=50, dst_ports=1) for i in range(6)])
        self.assertEqual(got, [None, None, None, None, "http_flood", None])

    def test_bursts_far_apart_do_not_add_up(self):
        ts = [0, 1, 2, 20, 21, 22, 40, 41]
        got = self.run_windows([host(ts=T + t, http_req=30, tcp_syn=30, dst_ports=1) for t in ts])
        self.assertEqual([g for g in got if g], [])

    def test_one_missing_second_still_counts(self):
        ts = [0, 1, 3, 4, 5]
        got = self.run_windows([host(ts=T + t, http_req=50, tcp_syn=50, dst_ports=1) for t in ts])
        self.assertEqual(got[-1], "http_flood")

    def test_slow_flood_needs_four_5s_windows(self):
        got = self.run_windows([host(ts=T + 5 * i, win=5, http_req=20, tcp_syn=20, dst_ports=1)
                                for i in range(4)])
        self.assertEqual(got, [None, None, None, "http_flood"])

    def test_two_slow_windows_like_real_browser_are_quiet(self):
        got = self.run_windows([host(ts=T + 5 * i, win=5, http_req=19, tcp_syn=28, dst_ports=1)
                                for i in range(2)])
        self.assertEqual(got, [None, None])

    def test_alert_says_how_long_it_lasted(self):
        d, s = detect.Deduper(), detect.SlowRuleState()
        a = None
        for i in range(5):
            a = detect._host_alert(host(ts=T + i, http_req=50, tcp_syn=50, dst_ports=1), LEGIT, d, s,
                                   legit_dns=set())
        self.assertEqual(a["evidence"]["sustained_windows"], 5)
        self.assertEqual(a["evidence"]["sustain_span_s"], 10.0)


class TestWebParsing(unittest.TestCase):
    @staticmethod
    def tcp(payload: bytes) -> bytes:
        ip = bytes([0x45, 0]) + (40 + len(payload)).to_bytes(2, "big") + bytes(5) + b"\x06" + bytes(2)
        ip += bytes([10, 0, 0, 4, 10, 0, 0, 254])
        seg = (40000).to_bytes(2, "big") + (8000).to_bytes(2, "big") + bytes(8) + b"\x50\x18" + bytes(6)
        return bytes(12) + b"\x08\x00" + ip + seg + payload

    def test_http_request_line(self):
        from capture.fastparse import parse
        self.assertTrue(parse(T, self.tcp(b"GET / HTTP/1.1\r\n\r\n")).http_req)
        self.assertIsNone(parse(T, self.tcp(b"HTTP/1.0 200 OK\r\n")).http_req)
        self.assertIsNone(parse(T, self.tcp(b"")).http_req)


if __name__ == "__main__":
    unittest.main()
