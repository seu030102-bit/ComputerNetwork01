"""실제 트래픽 재생 시험의 주소 바꾸기 (eval/real_replay.py)."""

import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.pcapio import read_pcap, write_pcap  # noqa: E402
from eval.real_replay import Rewriter, ip_b, mac_b, merge  # noqa: E402

USER, ROUTER = mac_b("08:00:27:aa:bb:cc"), mac_b("52:54:00:12:35:02")
LAB_H1, LAB_GW, LAB_DHCP = mac_b("00:00:00:00:00:01"), mac_b("00:00:00:00:00:fe"), mac_b("00:00:00:00:00:fd")


def _sum16(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def _ipv4(src: str, dst: str, proto: int, l4: bytes) -> bytes:
    hdr = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, ip_b(src), ip_b(dst)))
    hdr[10:12] = (~_sum16(bytes(hdr)) & 0xFFFF).to_bytes(2, "big")
    return bytes(hdr)


def _tcp(src: str, dst: str, sport: int, dport: int) -> bytes:
    seg = bytearray(struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x02, 1024, 0, 0)) + b"hello"
    pseudo = ip_b(src) + ip_b(dst) + struct.pack("!BBH", 0, 6, len(seg))
    seg[16:18] = (~_sum16(pseudo + bytes(seg)) & 0xFFFF).to_bytes(2, "big")
    return _ipv4(src, dst, 6, bytes(seg)) + bytes(seg)


def _udp(src: str, dst: str, sport: int, dport: int) -> bytes:
    seg = bytearray(struct.pack("!HHHH", sport, dport, 8 + 4, 0)) + b"data"
    pseudo = ip_b(src) + ip_b(dst) + struct.pack("!BBH", 0, 17, len(seg))
    seg[6:8] = (~_sum16(pseudo + bytes(seg)) & 0xFFFF).to_bytes(2, "big")
    return _ipv4(src, dst, 17, bytes(seg)) + bytes(seg)


def _valid(frame: bytes) -> bool:
    ip = frame[14:34]
    if _sum16(ip) != 0xFFFF:
        return False
    seg = frame[34:]
    pseudo = ip[12:20] + struct.pack("!BBH", 0, ip[9], len(seg))
    return _sum16(pseudo + seg) == 0xFFFF


class TestRewriter(unittest.TestCase):
    def setUp(self):
        self.rw = Rewriter({USER: LAB_H1, ROUTER: LAB_GW},
                           {ip_b("10.0.2.15"): ip_b("10.0.0.1"), ip_b("10.0.2.2"): ip_b("10.0.0.254")},
                           ROUTER, LAB_DHCP, ip_b("10.0.0.253"))

    def test_tcp_addresses_and_checksums(self):
        out = self.rw.rewrite(ROUTER + USER + b"\x08\x00" + _tcp("10.0.2.15", "93.184.216.34", 40000, 443))
        self.assertEqual((out[0:6], out[6:12]), (LAB_GW, LAB_H1))
        self.assertEqual((out[26:30], out[30:34]), (ip_b("10.0.0.1"), ip_b("93.184.216.34")))
        self.assertTrue(_valid(out))

    def test_arp_body_rewritten(self):
        arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + ROUTER + ip_b("10.0.2.2") + USER + ip_b("10.0.2.15")
        out = self.rw.rewrite(USER + ROUTER + b"\x08\x06" + arp)
        self.assertEqual(out[22:28] + out[28:32], LAB_GW + ip_b("10.0.0.254"))
        self.assertEqual(out[32:38] + out[38:42], LAB_H1 + ip_b("10.0.0.1"))

    def test_router_dhcp_reply_moves_to_lab_dhcp_server(self):
        out = self.rw.rewrite(b"\xff" * 6 + ROUTER + b"\x08\x00" + _udp("10.0.2.2", "255.255.255.255", 67, 68))
        self.assertEqual((out[6:12], out[26:30]), (LAB_DHCP, ip_b("10.0.0.253")))
        self.assertTrue(_valid(out))

    def test_merge_aligns_start(self):
        with tempfile.TemporaryDirectory() as d:
            a, b, o = Path(d, "a.pcap"), Path(d, "b.pcap"), Path(d, "o.pcap")
            write_pcap(a, [(100.0, b"A1"), (102.0, b"A2")])
            write_pcap(b, [(500.0, b"B1"), (501.0, b"B2")])
            self.assertEqual(merge(o, [a, b]), 4)
            self.assertEqual([(t, x) for t, x in read_pcap(o)],
                             [(100.0, b"A1"), (100.0, b"B1"), (101.0, b"B2"), (102.0, b"A2")])


if __name__ == "__main__":
    unittest.main()
