"""P2 13·14주차 검증: fastparse(scapy와 같은 판단), DHCP ACK 대응표, 차단 대상 경보 억제,
경보 pcap(clip), pcapio, 공개용 정리(publish).

scapy가 필요한 테스트는 WSL/Ubuntu에서만 돕니다. 나머지는 표준 라이브러리만 씁니다.
"""

import json
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.blocked import BlockState  # noqa: E402
from capture.clip import AlertClipper, clip_offline, clip_range  # noqa: E402
from capture.pcapio import read_pcap, write_pcap  # noqa: E402
from common.records import endpoint, make  # noqa: E402

try:
    import scapy.all  # noqa: F401
    HAVE_SCAPY = True
    scapy.all.conf.verb = 0
    import logging
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
except Exception:
    HAVE_SCAPY = False

T = 1763357400.0
ATK = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)
SRV = "00:00:00:00:00:fd"


def action(kind, ts, mac=None, port=None, exp=None, ok=True):
    return make("action", ts=ts, action=kind, target=endpoint(mac, None, "s1", port),
                alert_id=None, reason="t", expires_ts=exp, ok=ok, install_ms=1.0)


def alert(attack="arp_spoof", mac=ATK["mac"], port=4, ts=T):
    return {"type": "alert", "attack": attack, "ts": ts, "feature_ts": ts - 0.4, "win": 1,
            "alert_id": "rule-000001", "detector": "rule",
            "attacker": {"mac": mac, "ip": None, "sw": "s1", "port": port}}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


# ------------------------------------------------------------------ 차단 상태
class TestBlockState(Base):
    def state(self, *acts, since=None, ttl=300.0):
        f = self.tmp / "actions.jsonl"
        f.write_text("".join(json.dumps(a) + "\n" for a in acts), encoding="utf-8")
        st = BlockState(f, since=since, ttl=ttl)
        st.poll()
        return st, f

    def test_block_mac_suppresses_all_attacks_until_expiry(self):
        st, _ = self.state(action("block", T, mac=ATK["mac"], port=4, exp=T + 300))
        self.assertIn("block", st.why_suppressed(alert("syn_flood"), T + 10))
        self.assertIsNone(st.why_suppressed(alert("syn_flood"), T + 301))
        self.assertIsNone(st.why_suppressed(alert(mac="00:00:00:00:00:01", port=1), T + 10))

    def test_port_block_and_unblock(self):
        st, f = self.state(action("block", T, port=4))       # 만료 없음
        self.assertIn("port=4", st.why_suppressed(alert("mac_flood", mac=None), T + 999))
        with open(f, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(action("unblock", T + 5, port=4)) + "\n")
        st.poll()
        self.assertIsNone(st.why_suppressed(alert("mac_flood", mac=None), T + 6))

    def test_pre_drop_only_arp_and_ttl(self):
        st, _ = self.state(action("pre_drop", T, mac=ATK["mac"], port=4), ttl=60)
        self.assertIn("pre_drop", st.why_suppressed(alert("arp_spoof"), T + 1))
        self.assertIsNone(st.why_suppressed(alert("syn_flood"), T + 1))   # ARP만 버렸으니
        self.assertIsNone(st.why_suppressed(alert("arp_spoof"), T + 61))

    def test_ignores_failed_old_and_partial(self):
        st, f = self.state(action("block", T - 100, mac=ATK["mac"]),          # 지난 실험
                           action("block", T, mac="00:00:00:00:00:01", ok=False),
                           since=T - 1)
        self.assertEqual(st.applied, 0)
        with open(f, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(action("block", T, mac=ATK["mac"]))[:30])     # 덜 쓰인 줄
        st.poll()
        self.assertEqual(st.applied, 0)
        f.write_text(json.dumps(action("block", T, mac=ATK["mac"])) + "\n", encoding="utf-8")
        st.poll()                                                            # 비우고 새로 씀
        self.assertEqual(st.applied, 1)


class TestRuleBridgeSuppress(Base):
    def feed_spoof(self, bridge, ts):
        bridge.feed(make("feat_host", ts=ts, win=1, host=ATK, pkts=3, arp_rep=3,
                         arp_ip_claims=1, arp_ip_conflicts=1))

    def test_first_alert_marked_then_repeats_suppressed(self):
        from capture.live import RuleBridge
        sdn = self.tmp / "sdn"
        sdn.mkdir()
        acts = sdn / "actions.jsonl"
        now = time.time()
        acts.write_text(json.dumps(action("pre_drop", now - 1, mac=ATK["mac"], port=4)) + "\n",
                        encoding="utf-8")
        bridge = RuleBridge(self.tmp, sdn / "inbox.jsonl", BlockState(acts, since=now - 5))
        bridge.dedup.window = 0          # 반복 경보가 바로 나오게
        self.feed_spoof(bridge, T)
        self.feed_spoof(bridge, T + 1)
        self.feed_spoof(bridge, T + 2)
        bridge.close()
        rd = lambda p: [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines()]  # noqa: E731
        alerts = rd(self.tmp / "alerts_rule.jsonl")
        self.assertEqual(len(alerts), 1)
        self.assertIn("pre_drop", alerts[0]["evidence"]["already_blocked"])
        self.assertEqual(len(rd(self.tmp / "alerts_suppressed.jsonl")), 2)
        self.assertEqual(bridge.suppressed, 2)
        # pre_drop은 ARP만 막으므로 첫 경보는 SDN으로 보내 사후 차단까지 이어지게 한다(1건만)
        sent = rd(sdn / "inbox.jsonl")
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["alert_id"], alerts[0]["alert_id"])

    def test_without_block_all_alerts_go_to_inbox(self):
        from capture.live import RuleBridge
        bridge = RuleBridge(self.tmp, self.tmp / "inbox.jsonl",
                            BlockState(self.tmp / "none.jsonl"))
        self.feed_spoof(bridge, T)
        bridge.close()
        self.assertEqual((self.tmp / "inbox.jsonl").read_text(encoding="utf-8").count("\n"), 1)


# ------------------------------------------------------------------ pcap · clip
class TestPcapClip(Base):
    def test_pcapio_roundtrip(self):
        pk = [(T + i * 0.25, bytes([i]) * 60) for i in range(5)]
        f = self.tmp / "a.pcap"
        self.assertEqual(write_pcap(f, pk), 5)
        got = list(read_pcap(f))
        self.assertEqual([d for _, d in got], [d for _, d in pk])
        self.assertTrue(all(abs(a[0] - b[0]) < 1e-6 for a, b in zip(got, pk)))

    def test_live_clipper_window_and_index(self):
        c = AlertClipper(self.tmp, pre=1, post=1)
        for i in range(100):                       # T .. T+9.9, 0.1초 간격
            c.add(T + i * 0.1, b"\x00" * 60)
        a = alert(ts=T + 5)                        # 근거 창 [T+3.6, T+4.6]
        c.on_alert(a)
        self.assertEqual(c.due(T + 5.5), [])       # 아직 경보 뒤 1초가 안 지남
        lines = c.write(c.due(T + 6.1))
        s, e = clip_range(a, 1, 1)
        self.assertAlmostEqual(s, T + 2.6)
        self.assertAlmostEqual(e, T + 6.0)
        self.assertEqual(lines[0]["packets"], 35)  # T+2.6 .. T+6.0
        idx = (self.tmp / "alert_pcaps" / "index.jsonl").read_text(encoding="utf-8")
        self.assertIn("alert_pcaps/rule-000001.pcap", idx)
        self.assertEqual(len(list(read_pcap(self.tmp / "alert_pcaps" / "rule-000001.pcap"))), 35)

    def test_clipper_memory_cap(self):
        c = AlertClipper(self.tmp, max_bytes=1000)
        for i in range(50):
            c.add(T + i * 0.01, b"\x00" * 100)
        self.assertLessEqual(c.buf_bytes, 1000)
        self.assertEqual(len(c.buf), 10)

    def test_offline_clip(self):
        write_pcap(self.tmp / "capture.pcap", [(T + i, b"\x01" * 60) for i in range(30)])
        (self.tmp / "alerts_rule.jsonl").write_text(json.dumps(alert(ts=T + 15)) + "\n",
                                                    encoding="utf-8")
        lines = clip_offline(self.tmp, [self.tmp / "alerts_rule.jsonl"], pre=2, post=3)
        self.assertEqual(lines[0]["packets"], 7)   # T+12.6..T+18 → 13~18


# ------------------------------------------------------------------ scapy 필요
@unittest.skipUnless(HAVE_SCAPY, "scapy 없음 (WSL/Ubuntu에서 실행)")
class TestFastParseMatchesScapy(unittest.TestCase):
    def cases(self):
        from scapy.all import (ARP, BOOTP, DHCP, DNS, DNSQR, ICMP, IP, TCP, UDP, Dot1Q, Ether,
                               IPerror, IPv6, TCPerror)
        E = Ether(src=ATK["mac"], dst="00:00:00:00:00:01")
        return [
            E / ARP(op=2, psrc="10.0.0.254", pdst="10.0.0.1", hwsrc=ATK["mac"]),
            E / IP(src="10.0.0.4", dst="10.0.0.1") / TCP(dport=80, flags="S"),
            E / IP(src="10.0.0.4", dst="10.0.0.1") / TCP(dport=80, flags="SA") / (b"x" * 30),
            E / IP(frag=5) / TCP(flags="S"),
            E / IP(flags=1) / TCP(flags="R"),
            E / IPv6() / TCP(flags="SA"),
            E / Dot1Q() / IP() / TCP(dport=22, flags="S"),
            E / IP() / ICMP(type=3) / IPerror() / TCPerror(flags="R"),
            E / IP() / UDP(sport=53, dport=999) / DNS(qr=1, qd=DNSQR(qname="a.lab.test")),
            E / IP() / UDP(sport=5355, dport=999) / DNS(qr=1),
            E / IP() / UDP(sport=67, dport=68) / BOOTP(yiaddr="10.0.0.9", chaddr=b"\x02" * 6)
            / DHCP(options=[("message-type", 5), "end"]),
            E / IP() / UDP(sport=68, dport=67) / BOOTP() / DHCP(options=[("message-type", 1),
                                                                      ("message-type", 3), "end"]),
            E / IP() / UDP(sport=1000, dport=67) / BOOTP() / DHCP(options=[("message-type", 1)]),
            E / IP() / UDP(sport=1, dport=7) / (b"payload" * 3),
        ]

    def test_same_fields(self):
        from scapy.all import ARP, BOOTP, DHCP, DNS, ICMP, IP, TCP, UDP, Ether

        from capture.fastparse import parse
        for c in self.cases():
            raw = bytes(c)
            s, p = Ether(raw), parse(T, raw)
            with self.subTest(c.summary()):
                self.assertEqual(p.size, len(s))
                self.assertEqual(p.arp_op, s[ARP].op if s.haslayer(ARP) else None)
                self.assertEqual(p.ip_src, s[IP].src if s.haslayer(IP) else None)
                self.assertEqual(p.tcp_flags, int(s[TCP].flags) if s.haslayer(TCP) else None)
                self.assertEqual(p.udp_dport is not None, s.haslayer(UDP))
                self.assertEqual(p.dns_qr is not None, s.haslayer(DNS))
                if s.haslayer(DNS):
                    self.assertEqual(p.dns_qr, s[DNS].qr)
                self.assertEqual(p.icmp_type, s[ICMP].type if s.haslayer(ICMP) else None)
                self.assertEqual(bool(p.bootp), s.haslayer(BOOTP))
                kind = None
                if s.haslayer(DHCP):
                    for o in s[DHCP].options:
                        if isinstance(o, tuple) and o[0] == "message-type":
                            kind = {1: "discover", 2: "offer", 3: "request", 5: "ack"}.get(o[1])
                self.assertEqual(p.dhcp_kind, kind)

    def test_scapy_time_equals_pcapio_time(self):
        import tempfile as tf

        from scapy.all import ARP, Ether, PcapReader, wrpcap
        pk = Ether() / ARP()
        pk.time = 1795238546.044428
        with tf.TemporaryDirectory() as d:
            f = Path(d) / "a.pcap"
            wrpcap(str(f), [pk])
            with PcapReader(str(f)) as r:
                self.assertEqual(float(next(iter(r)).time), next(read_pcap(f))[0])


@unittest.skipUnless(HAVE_SCAPY, "scapy 없음 (WSL/Ubuntu에서 실행)")
class TestDhcpBinding(unittest.TestCase):
    def ack(self, ts, server, client, ip="10.0.0.1"):
        from scapy.all import BOOTP, DHCP, IP, UDP, Ether
        p = (Ether(src=server, dst="ff:ff:ff:ff:ff:ff") / IP(src="10.0.0.253")
             / UDP(sport=67, dport=68)
             / BOOTP(op=2, yiaddr=ip, chaddr=bytes.fromhex(client.replace(":", "")))
             / DHCP(options=[("message-type", 5), "end"]))
        p.time = ts
        return p

    def arp(self, ts, mac, ip):
        from scapy.all import ARP, Ether
        p = Ether(src=mac) / ARP(op=2, psrc=ip, pdst=ip, hwsrc=mac)
        p.time = ts
        return p

    def agg(self):
        from capture.features import FeatureAggregator, hosts_from_env
        return FeatureAggregator(*hosts_from_env(), legit_dhcp={SRV})

    def test_ack_binds_client_not_server(self):
        a = self.agg()
        a.add(self.ack(T, SRV, "00:00:00:00:00:01"))
        self.assertEqual(a.bindings["10.0.0.1"], "00:00:00:00:00:01")
        a.add(self.arp(T + 0.5, "00:00:00:00:00:01", "10.0.0.1"))      # 진짜 주인 → 충돌 아님
        h1 = [r for r in a.flush(None)[1][0] if r["host"]["mac"] == "00:00:00:00:00:01"][0]
        self.assertEqual(h1["arp_ip_conflicts"], 0)

    def test_rogue_ack_ignored(self):
        a = self.agg()
        a.add(self.ack(T, ATK["mac"], ATK["mac"]))
        self.assertNotIn("10.0.0.1", a.bindings)


@unittest.skipUnless(HAVE_SCAPY, "scapy 없음 (WSL/Ubuntu에서 실행)")
class TestPublishSanitizer(unittest.TestCase):
    def test_payload_zeroed_dns_kept_checksums_valid(self):
        from scapy.all import BOOTP, DHCP, DNS, DNSQR, IP, TCP, UDP, Ether

        from capture.publish import Sanitizer
        san = Sanitizer()
        http = Ether() / IP(src="10.0.0.254", dst="8.8.8.8") / TCP(sport=8000, flags="PA") / \
            b"<html>Directory listing for /home/me</html>"
        out = Ether(san.packet(bytes(http)))
        self.assertEqual(len(out), len(http))
        self.assertEqual(bytes(out[TCP].payload), bytes(len(http[TCP].payload)))
        self.assertEqual(out[IP].dst, "192.0.2.1")                    # 실험망 밖 주소
        for layer in (IP, TCP):
            fixed = Ether(bytes(out))
            del fixed[layer].chksum
            self.assertEqual(Ether(bytes(fixed))[layer].chksum, out[layer].chksum)

        dns = Ether() / IP() / UDP(sport=53, dport=999) / DNS(qr=1, qd=DNSQR(qname="a.lab.test"))
        self.assertEqual(Ether(san.packet(bytes(dns)))[DNS].qd.qname, b"a.lab.test.")

        dhcp = Ether() / IP() / UDP(sport=68, dport=67) / BOOTP() / DHCP(
            options=[("message-type", 1), ("hostname", b"KimsLaptop"), "end"])
        opts = Ether(san.packet(bytes(dhcp)))[DHCP].options
        self.assertIn(("hostname", b"xxxxxxxxxx"), opts)
        self.assertIn(("message-type", 1), opts)


if __name__ == "__main__":
    unittest.main()
