"""IP-MAC-포트 대응표 (DHCP Snooping / DAI 스타일, OS-Ken 불필요).

P2 capture/features.py 와 같은 규칙:
- DHCP ACK 가 가장 신뢰 → IP에 MAC·포트를 덮어씀
- ARP 응답은 표에 없으면 등록, 있으면 MAC이 다를 때 충돌(사전 차단 대상)
"""

from __future__ import annotations

from dataclasses import dataclass


def normalize_chaddr(chaddr) -> str | None:
    """DHCP chaddr(클라이언트 하드웨어 주소)를 소문자 콜론 MAC으로. 알 수 없으면 None.

    os-ken 버전에 따라 bytes(16바이트 패딩) 또는 "aa:bb:cc:dd:ee:ff" 문자열로 온다.
    """
    if isinstance(chaddr, (bytes, bytearray)) and len(chaddr) >= 6:
        return ":".join(f"{b:02x}" for b in chaddr[:6])
    if isinstance(chaddr, str):
        c = chaddr.strip().lower().replace("-", ":")
        if c.count(":") == 5 and len(c) == 17:
            return c
    return None


@dataclass(frozen=True)
class Binding:
    ip: str
    mac: str
    port: int | None = None
    source: str = "arp"     # static(게이트웨이·서버 사전 등록) | dhcp | arp(처음 본 ARP)


class BindingTable:
    """ip -> Binding. 정상 DHCP 서버 MAC 목록으로 OFFER/ACK 신뢰 범위를 좁힐 수 있음."""

    def __init__(self, legit_dhcp: set[str] | None = None):
        self._t: dict[str, Binding] = {}
        self.legit_dhcp = {m.lower() for m in (legit_dhcp or set())}

    def get(self, ip: str) -> Binding | None:
        return self._t.get(ip)

    def items(self):
        return self._t.items()

    def set_binding(self, ip: str, mac: str, port: int | None = None,
                    source: str = "static") -> Binding | None:
        """대응표를 강제 등록/갱신 (검증 없음). 기본은 사전 등록(static)."""
        if not ip or ip == "0.0.0.0" or not mac:
            return None
        b = Binding(ip=ip, mac=mac.lower(), port=port, source=source)
        self._t[ip] = b
        return b

    def learn_dhcp_ack(
        self, ip: str, mac: str, port: int | None = None, *,
        server_mac: str | None = None,
    ) -> Binding | None:
        """DHCP ACK로 표를 갱신.

        ``server_mac`` 이 주어지고 legit_dhcp가 있으면 서버 MAC만 검사하고,
        바인딩에는 클라이언트 ``mac`` 을 넣는다.
        """
        if not ip or ip == "0.0.0.0" or not mac:
            return None
        if self.legit_dhcp:
            check = (server_mac or mac).lower()
            if check not in self.legit_dhcp:
                return None
        return self.set_binding(ip, mac, port, source="dhcp")

    def observe_arp_reply(self, ip: str, mac: str, port: int | None = None) -> str:
        """ARP is-at 처리.

        반환: ``ok`` | ``learn`` | ``conflict``
        - conflict: 표의 MAC과 다름 → 사전 차단 대상
        - learn: 표에 없어 등록
        - ok: 표와 일치
        """
        if not ip or not mac:
            return "ok"
        mac = mac.lower()
        cur = self._t.get(ip)
        if cur is None:
            self._t[ip] = Binding(ip=ip, mac=mac, port=port, source="arp")
            return "learn"
        if cur.mac != mac:
            return "conflict"
        # 같은 MAC이 다른 포트에서 오면 MAC 위조(복제) → 충돌
        if cur.port is not None and port is not None and cur.port != port:
            return "conflict"
        # 포트만 비어 있으면 채움
        if cur.port is None and port is not None:
            self._t[ip] = Binding(ip=ip, mac=mac, port=port, source=cur.source)
        return "ok"

    def forget_learned(self, ips) -> list[str]:
        """처음 본 ARP로 배운(arp) 항목만 지움. static·dhcp는 신뢰 항목이라 남김.

        오차단된 호스트를 풀어 줄 때, 잘못 배운 항목 때문에 곧바로 다시 막히는 것을 막는다.
        """
        gone = []
        for ip in list(ips):
            b = self._t.get(ip)
            if b is not None and b.source == "arp":
                del self._t[ip]
                gone.append(ip)
        return gone
