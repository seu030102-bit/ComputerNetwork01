"""구간 경보(mac_flood·dhcp_starve)의 공격 포트를 컨트롤러가 직접 찾는다 (OS-Ken 불필요).

캡처는 스위치 미러 포트(mon0)에서 만들어져 입구 포트 정보가 없고, 위조 MAC은
meta의 MAC→포트 표에도 없다. 그래서 구간 경보의 attacker는 port=None이 된다.
컨트롤러는 packet_in의 in_port를 알기 때문에, 최근 "모르는 출발 MAC"이 가장 많이
들어온 포트를 공격 포트로 본다.
"""

from __future__ import annotations

import os
from collections import defaultdict, deque

# 구간 경보라서 MAC·포트가 비는 공격
SEGMENT_ATTACKS = ("mac_flood", "dhcp_starve")
LOOKBACK_SEC = 10.0   # 경보를 받은 시각 기준으로 거슬러 보는 시간
MIN_UNKNOWN_MACS = 10  # 이보다 적으면 우연일 수 있어 차단하지 않음
DOMINANCE = 0.8       # 1등 포트가 위조 MAC의 이 비율 이상일 때만 확정

# DHCP 고갈 포트 판별. 정상 기기는 응답이 늦으면 같은 MAC으로 다시 요청하거나(RFC 2131, 4±1초)
# OFFER를 받아 REQUEST를 보낸다. 고갈 공격은 MAC을 한 번 쓰고 버린다. 그래서 "DHCP 메시지를 한 번만
# 보내고 끝난 MAC"을 센다. (서로 다른 MAC 2개만 보고 막던 12/23 기준은 정상 기기 6대가 동시에
# 접속하면 그 포트를 막았다: eval/results/w15/dhcp_join.md)
DHCP_ABANDON_SEC = 6.0     # 이만큼 지나도 두 번째 메시지가 없으면 버려진 MAC
MIN_ABANDONED_MACS = 3     # 버려진 MAC이 이만큼 모인 포트를 막음
MIN_ONESHOT_BURST = 20     # 기다리지 않고 바로 막는 기준: 한 번만 보인 MAC이 10초 안에 이만큼
# MAC마다 메시지를 2개 이상 보내면 위의 "한 번만 보인 MAC" 기준을 피한다(회피). 그래서 메시지 수와
# 무관하게 "한 포트에서 10초 안에 처음 DHCP를 보낸 서로 다른 새 MAC 수"도 본다. 정상 동시 접속은
# 기껏 10여 대라 20을 넘지 않지만, 고갈 공격은 MAC당 몇 개를 보내든 새 MAC이 수십~수백 개가 된다.
MIN_DISTINCT_NEW_MACS = 20
DHCP_MEMORY_SEC = 60.0


class PortWatch:
    def __init__(self, known_macs=(), lookback: float = LOOKBACK_SEC,
                 min_macs: int = MIN_UNKNOWN_MACS, dominance: float = DOMINANCE,
                 max_events: int = 20000):
        self.known = {m.lower() for m in known_macs}
        self.lookback = lookback
        self.min_macs = min_macs
        self.dominance = dominance
        self._ev = deque(maxlen=max_events)  # (ts, dpid, port, mac)
        self._dhcp: dict[tuple[int, str], list] = {}  # (dpid, mac) → [첫 시각, 포트, 메시지 수]
        self._max_dhcp = max_events

    def seen(self, ts: float, dpid: int, port: int, mac: str) -> None:
        """packet_in마다 호출. 등록된 호스트 MAC은 무시."""
        mac = (mac or "").lower()
        if mac and mac not in self.known:
            self._ev.append((ts, dpid, int(port), mac))

    def seen_dhcp(self, ts: float, dpid: int, port: int, mac: str) -> None:
        """미등록 MAC이 보낸 DHCP 클라이언트 메시지(DISCOVER·REQUEST …)마다 호출."""
        mac = (mac or "").lower()
        if not mac or mac in self.known:
            return
        rec = self._dhcp.get((dpid, mac))
        if rec is not None and ts - rec[0] <= DHCP_MEMORY_SEC:
            rec[2] += 1
            return
        if len(self._dhcp) >= self._max_dhcp:
            self._dhcp = {k: v for k, v in self._dhcp.items() if ts - v[0] <= DHCP_MEMORY_SEC}
        if len(self._dhcp) < self._max_dhcp:
            self._dhcp[(dpid, mac)] = [ts, int(port), 1]

    def _top(self, per_port: dict, need: int) -> int | None:
        """가장 많은 포트. 개수가 모자라거나 여러 포트에 퍼져 있으면 None."""
        total = sum(per_port.values())
        if not total:
            return None
        port, n = max(per_port.items(), key=lambda kv: kv[1])
        return port if n >= need and n / total >= self.dominance else None

    def suspect_dhcp(self, now: float, dpid: int = 1) -> int | None:
        """고갈 공격으로 보이는 포트. 근거가 아직 부족하면 None.

        세 가지 중 하나라도 맞으면 그 포트: ① 한 번만 보낸 MAC이 10초 안에 20개 이상(빠른 고전 공격),
        ② 6초가 지나도 두 번째 메시지가 없는 버려진 MAC 3개 이상(느린 공격), ③ 메시지 수와 무관하게
        10초 안에 처음 DHCP를 보낸 새 MAC이 20개 이상(MAC마다 여러 번 보내는 회피 공격)."""
        burst, abandoned, distinct = defaultdict(int), defaultdict(int), defaultdict(int)
        for (d, _mac), (first, port, n) in self._dhcp.items():
            if d != dpid or first > now:
                continue
            age = now - first
            if age <= self.lookback:
                distinct[port] += 1
                if n == 1:
                    burst[port] += 1
            if n == 1 and DHCP_ABANDON_SEC <= age <= DHCP_ABANDON_SEC + self.lookback:
                abandoned[port] += 1
        found = self._top(burst, MIN_ONESHOT_BURST) or self._top(abandoned, MIN_ABANDONED_MACS)
        if found is None and not os.environ.get("PORTWATCH_NO_DISTINCT"):
            # 시험용 토글: PORTWATCH_NO_DISTINCT=1이면 "서로 다른 새 MAC 수" 기준을 끈다.
            # 회피 공격(MAC마다 2개씩)이 예전 로직으로는 안 막히는 것을 보이는 데 쓴다.
            found = self._top(distinct, MIN_DISTINCT_NEW_MACS)
        return found

    def suspect(self, now: float, dpid: int = 1, skip_dhcp: bool = False) -> int | None:
        """최근 위조 MAC이 가장 많이 들어온 포트. 근거가 약하면 None.

        DHCP로 두 번 이상 말한 MAC은 진짜 기기로 보고 뺀다. skip_dhcp면 DHCP를 쓴 MAC을 모두 뺀다
        (dhcp_starve 경보는 suspect_dhcp가 판단하므로, 여기서 같은 MAC을 다시 세지 않게)."""
        macs = defaultdict(set)
        for ts, d, port, mac in self._ev:
            if d == dpid and now - self.lookback <= ts <= now:
                rec = self._dhcp.get((d, mac))
                if rec is not None and (skip_dhcp or rec[2] > 1):
                    continue
                macs[port].add(mac)
        return self._top({p: len(m) for p, m in macs.items()}, self.min_macs)


def with_port(alert: dict, port: int | None, sw: str = "s1") -> dict:
    """구간 경보에 port가 비어 있으면 찾은 포트를 채운 사본을 돌려준다."""
    atk = alert.get("attacker") or {}
    if port is None or atk.get("mac") or atk.get("port") is not None:
        return alert
    return {**alert, "attacker": {**atk, "sw": atk.get("sw") or sw, "port": int(port)}}
