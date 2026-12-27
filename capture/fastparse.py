"""패킷 바이트 → 특징 계산에 필요한 필드만 뽑는 경량 파서 (P2, 13주차).

scapy로 패킷 전체를 해석하면 초당 3~4천 개가 한계였고(capture/bench.py offline),
실험망 최대 초당 패킷(port_scan 순간 약 4,200개)보다 느렸습니다. 특징에 필요한 건
이더넷·ARP·IPv4·TCP/UDP/ICMP 헤더와 DHCP·DNS 몇 바이트뿐이라 struct로 직접 읽습니다.

**scapy와 같은 판단**을 하도록 맞췄습니다(scapy 2.5 기준, 테스트·21개 실험 재추출로 확인):
  - VLAN(802.1Q) 태그는 건너뜀
  - IPv4 조각 중 offset≠0 인 조각은 TCP/UDP로 보지 않음, 페이로드 길이는 IP total length 기준
  - TCP는 IPv6 위의 것도 셈 (feature 코드가 받은 쪽 SYN+ACK/RST, 구간 SYN을 IP 버전 없이 셈)
  - ICMP 오류 안에 든 TCP 헤더는 TCP로 보지 않음
  - DNS = UDP 출발/도착 포트 53 또는 5353 이고 페이로드가 있음. LLMNR(5355)은 DNS 아님
  - BOOTP = UDP (67→68), (68→67), (67→67). DHCP = BOOTP 뒤 magic cookie가 있을 때
표준 라이브러리만 씁니다.
"""

from __future__ import annotations

_DHCP_KIND = {1: "discover", 2: "offer", 3: "request", 5: "ack"}
_MAGIC = b"\x63\x82\x53\x63"
_BOOTP_PORTS = {(67, 68), (68, 67), (67, 67)}
_DNS_PORTS = (53, 5353)
_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")


def _mac(b: bytes) -> str:
    return "%02x:%02x:%02x:%02x:%02x:%02x" % tuple(b)


def _ip(b: bytes) -> str:
    return "%d.%d.%d.%d" % tuple(b)


class Pkt:
    """특징 계산에 쓰는 필드. 해당 계층이 없으면 None."""
    __slots__ = ("ts", "size", "smac", "dmac", "etype",
                 "arp_op", "arp_psrc", "arp_pdst", "arp_hwsrc",
                 "ip_src", "ip_dst", "tcp_sport", "tcp_dport", "tcp_flags", "tcp_seq", "tcp_ack", "udp_sport", "udp_dport",
                 "dns_qr", "http_req", "icmp_type", "dhcp_kind", "bootp", "yiaddr", "chaddr")

    def __init__(self):
        for f in self.__slots__:
            setattr(self, f, None)


def parse(ts: float, data: bytes) -> Pkt | None:
    """이더넷 프레임 → Pkt. 14바이트 미만이면 None."""
    n = len(data)
    if n < 14:
        return None
    p = Pkt()
    p.ts, p.size = ts, n
    p.dmac, p.smac = _mac(data[0:6]), _mac(data[6:12])
    etype = (data[12] << 8) | data[13]
    off = 14
    while etype in (0x8100, 0x88A8) and n >= off + 4:     # VLAN 태그
        etype = (data[off + 2] << 8) | data[off + 3]
        off += 4
    p.etype = etype

    if etype == 0x0806:                                     # ARP
        if n >= off + 28:
            p.arp_op = (data[off + 6] << 8) | data[off + 7]
            p.arp_hwsrc = _mac(data[off + 8:off + 14])
            p.arp_psrc = _ip(data[off + 14:off + 18])
            p.arp_pdst = _ip(data[off + 24:off + 28])
        return p

    if etype == 0x86DD:                                     # IPv6: TCP 플래그만
        if n >= off + 40 and data[off + 6] == 6 and n >= off + 40 + 14:
            t = off + 40
            p.tcp_dport = (data[t + 2] << 8) | data[t + 3]
            p.tcp_flags = data[t + 13]
        return p

    if etype != 0x0800 or n < off + 20:
        return p
    ihl = (data[off] & 0x0F) * 4
    tot = (data[off + 2] << 8) | data[off + 3]
    frag = ((data[off + 6] << 8) | data[off + 7]) & 0x1FFF
    proto = data[off + 9]
    p.ip_src, p.ip_dst = _ip(data[off + 12:off + 16]), _ip(data[off + 16:off + 20])
    if frag:
        return p
    l4 = off + ihl
    end = min(n, off + tot) if tot >= ihl else n

    if proto == 6:
        if end >= l4 + 14:
            p.tcp_sport = (data[l4] << 8) | data[l4 + 1]
            p.tcp_dport = (data[l4 + 2] << 8) | data[l4 + 3]
            p.tcp_flags = data[l4 + 13]
            p.tcp_seq = int.from_bytes(data[l4 + 4:l4 + 8], "big")
            p.tcp_ack = int.from_bytes(data[l4 + 8:l4 + 12], "big")
            pl = l4 + (data[l4 + 12] >> 4) * 4
            # 요청 줄로 시작하는 TCP 조각 = HTTP 요청 1개 (포트와 무관, 평문 HTTP만)
            if end > pl and data[pl:min(end, pl + 8)].startswith(_HTTP_METHODS):
                p.http_req = True
    elif proto == 17:
        if end >= l4 + 8:
            sport = (data[l4] << 8) | data[l4 + 1]
            dport = (data[l4 + 2] << 8) | data[l4 + 3]
            ulen = (data[l4 + 4] << 8) | data[l4 + 5]
            p.udp_sport, p.udp_dport = sport, dport
            pl, pend = l4 + 8, min(end, l4 + ulen) if ulen >= 8 else end
            if pend > pl:
                if sport in _DNS_PORTS or dport in _DNS_PORTS:
                    p.dns_qr = (data[pl + 2] >> 7) if pend > pl + 2 else 0
                elif (sport, dport) in _BOOTP_PORTS:
                    _bootp(p, data, pl, pend)
    elif proto == 1:
        if end > l4:
            p.icmp_type = data[l4]
    return p


def _bootp(p: Pkt, data: bytes, pl: int, end: int) -> None:
    p.bootp = True
    if end >= pl + 20:
        p.yiaddr = _ip(data[pl + 16:pl + 20])
    if end >= pl + 44:
        p.chaddr = bytes(data[pl + 28:pl + 44])
    o = pl + 236
    if end < o + 4 or data[o:o + 4] != _MAGIC:
        return
    o += 4
    kind = None
    while o < end:                     # 옵션: 같은 옵션이 여럿이면 scapy처럼 마지막 값
        tag = data[o]
        if tag == 255:
            break
        if tag == 0:
            o += 1
            continue
        if o + 1 >= end:
            break
        ln = data[o + 1]
        if tag == 53 and ln >= 1 and o + 2 < end:
            kind = _DHCP_KIND.get(data[o + 2])
        o += 2 + ln
    p.dhcp_kind = kind

