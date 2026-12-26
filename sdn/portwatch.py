"""구간 경보(mac_flood·dhcp_starve)의 공격 포트를 컨트롤러가 직접 찾는다 (OS-Ken 불필요).

캡처는 스위치 미러 포트(mon0)에서 만들어져 입구 포트 정보가 없고, 위조 MAC은
meta의 MAC→포트 표에도 없다. 그래서 구간 경보의 attacker는 port=None이 된다.
컨트롤러는 packet_in의 in_port를 알기 때문에, 최근 "모르는 출발 MAC"이 가장 많이
들어온 포트를 공격 포트로 본다.
"""

from __future__ import annotations

from collections import defaultdict, deque

# 구간 경보라서 MAC·포트가 비는 공격
SEGMENT_ATTACKS = ("mac_flood", "dhcp_starve")
LOOKBACK_SEC = 10.0   # 경보를 받은 시각 기준으로 거슬러 보는 시간
MIN_UNKNOWN_MACS = 10  # 이보다 적으면 우연일 수 있어 차단하지 않음
DOMINANCE = 0.8       # 1등 포트가 위조 MAC의 이 비율 이상일 때만 확정
MIN_DHCP_DISCOVER_MACS = 2  # 같은 포트의 서로 다른 미등록 DHCPDISCOVER 출처


class PortWatch:
    def __init__(self, known_macs=(), lookback: float = LOOKBACK_SEC,
                 min_macs: int = MIN_UNKNOWN_MACS, dominance: float = DOMINANCE,
                 min_dhcp_macs: int = MIN_DHCP_DISCOVER_MACS,
                 max_events: int = 20000):
        self.known = {m.lower() for m in known_macs}
        self.lookback = lookback
        self.min_macs = min_macs
        self.dominance = dominance
        self._ev = deque(maxlen=max_events)  # (ts, dpid, port, mac)
        self.min_dhcp_macs = min_dhcp_macs
        self._dhcp_ev = deque(maxlen=max_events)  # DHCPDISCOVER only

    def seen(self, ts: float, dpid: int, port: int, mac: str) -> None:
        """packet_in마다 호출. 등록된 호스트 MAC은 무시."""
        mac = (mac or "").lower()
        if mac and mac not in self.known:
            self._ev.append((ts, dpid, int(port), mac))

    def seen_dhcp_discover(self, ts: float, dpid: int, port: int, mac: str) -> None:
        """Record an unknown source MAC only when its packet is DHCPDISCOVER."""
        mac = (mac or "").lower()
        if mac and mac not in self.known:
            self._dhcp_ev.append((ts, dpid, int(port), mac))

    def suspect_dhcp(self, now: float, dpid: int = 1) -> int | None:
        """Identify one lab host rapidly when it emits distinct DHCP identities.

        A single DHCP client can retransmit DISCOVER, but it cannot normally use
        multiple Ethernet source MACs on its directly connected Mininet port.
        Keep the generic MAC-flood threshold unchanged for all other traffic.
        """
        per_port = defaultdict(set)
        for ts, d, port, mac in self._dhcp_ev:
            if d == dpid and now - self.lookback <= ts <= now:
                per_port[port].add(mac)
        total = sum(len(s) for s in per_port.values())
        if total < self.min_dhcp_macs:
            return None
        port, macs = max(per_port.items(), key=lambda kv: len(kv[1]))
        if len(macs) < self.min_dhcp_macs or len(macs) / total < self.dominance:
            return None
        return port

    def suspect(self, now: float, dpid: int = 1) -> int | None:
        """최근 위조 MAC이 가장 많이 들어온 포트. 근거가 약하면 None."""
        per_port = defaultdict(set)
        for ts, d, port, mac in self._ev:
            if d == dpid and now - self.lookback <= ts <= now:
                per_port[port].add(mac)
        total = sum(len(s) for s in per_port.values())
        if total < self.min_macs:
            return None
        port, macs = max(per_port.items(), key=lambda kv: len(kv[1]))
        if len(macs) < self.min_macs or len(macs) / total < self.dominance:
            return None
        return port


def with_port(alert: dict, port: int | None, sw: str = "s1") -> dict:
    """구간 경보에 port가 비어 있으면 찾은 포트를 채운 사본을 돌려준다."""
    atk = alert.get("attacker") or {}
    if port is None or atk.get("mac") or atk.get("port") is not None:
        return alert
    return {**alert, "attacker": {**atk, "sw": atk.get("sw") or sw, "port": int(port)}}
