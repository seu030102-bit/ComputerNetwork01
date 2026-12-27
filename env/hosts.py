"""실험망 호스트 정의 — 단 하나의 기준 (single source of truth).

Mininet 토폴로지(topo.py)와 meta.json(run.py)을 모두 이 목록에서 만듭니다.
MAC·IP·포트를 두 곳에 따로 적으면 반드시 어긋나므로, 바꿀 때는 여기만 고칩니다.

포트 번호 = 스위치 s1의 포트 = s1-eth<port>. data-format.md의 endpoint와 같은 의미.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace

SWITCH = "s1"
# 토폴로지: single(기본, 스위치 1대) | multi(스위치 3대) | large(스위치 10대, 정상 PC 40대 추가). 컨트롤러·캡처·실험이 같은 값을 봐야 하므로
# 환경변수로 정하고 자식 프로세스가 물려받는다 (run_demo.sh가 multi_*·large_* 시나리오에서 설정).
TOPO = os.environ.get("LAB_TOPO", "single")
SUBNET = "10.0.0.0/24"
PREFIX = 24


@dataclass(frozen=True)
class HostSpec:
    name: str       # Mininet 호스트 이름 (h1, gw, ...)
    role: str       # client / gateway / dhcp_server / attacker / attacker_alt
    mac: str        # 소문자 콜론 (data-format.md 규칙)
    ip: str         # 10.0.0.X
    port: int       # <sw>-eth<port>
    sw: str = SWITCH

    def endpoint(self) -> dict:
        return {"mac": self.mac, "ip": self.ip, "sw": self.sw, "port": self.port}


# 스위치 1대 + 정상 PC 3대 + 게이트웨이 + DHCP 서버 + 공격자 2대
HOSTS: list[HostSpec] = [
    HostSpec("h1",   "client",      "00:00:00:00:00:01", "10.0.0.1",   1),
    HostSpec("h2",   "client",      "00:00:00:00:00:02", "10.0.0.2",   2),
    HostSpec("h3",   "client",      "00:00:00:00:00:03", "10.0.0.3",   3),
    HostSpec("h4",   "attacker",    "00:00:00:00:00:04", "10.0.0.4",   4),
    HostSpec("h5",   "attacker_alt", "00:00:00:00:00:05", "10.0.0.5",   7),
    HostSpec("gw",   "gateway",     "00:00:00:00:00:fe", "10.0.0.254", 5),
    HostSpec("dhcp", "dhcp_server", "00:00:00:00:00:fd", "10.0.0.253", 6),
]

GATEWAY_IP = "10.0.0.254"

# multi: s1(중심)에 h1·gw·dhcp, s2에 h2·h4(공격자), s3에 h3·h5(공격자). 포트 번호는 single과 같다.
SWITCHES: list[str] = [SWITCH]
TRUNKS: list[tuple[str, int, str, int]] = []       # (스위치, 포트, 스위치, 포트)
if TOPO == "multi":
    _PLACE = {"h2": "s2", "h4": "s2", "h3": "s3", "h5": "s3"}
    HOSTS = [replace(h, sw=_PLACE.get(h.name, SWITCH)) for h in HOSTS]
    SWITCHES = ["s1", "s2", "s3"]
    TRUNKS = [("s1", 10, "s2", 10), ("s1", 11, "s3", 10)]
elif TOPO == "large":
    # 규모 확장 시험: 스위치 10대를 3단 트리로 잇는다. s1(중심) 아래 s2·s3·s4, 그 아래 s5~s10.
    # 기본 호스트는 multi와 같은 자리(h2·h4는 s2, h3·h5는 s3)이고, 정상 PC c01~cNN을 s2~s10에 고르게 더한다.
    # 가장 먼 두 호스트 사이(s5 → s2 → s1 → s4 → s10)는 스위치 5대를 지난다.
    _PLACE = {"h2": "s2", "h4": "s2", "h3": "s3", "h5": "s3"}
    HOSTS = [replace(h, sw=_PLACE.get(h.name, SWITCH)) for h in HOSTS]
    SWITCHES = [f"s{i}" for i in range(1, 11)]
    TRUNKS = [("s1", 10, "s2", 10), ("s1", 11, "s3", 10), ("s1", 12, "s4", 10),
              ("s2", 11, "s5", 10), ("s2", 12, "s6", 10), ("s3", 11, "s7", 10),
              ("s3", 12, "s8", 10), ("s4", 11, "s9", 10), ("s4", 12, "s10", 10)]
    _N = int(os.environ.get("LAB_LARGE_CLIENTS", "40"))
    if not 1 <= _N <= 80:
        raise ValueError(f"LAB_LARGE_CLIENTS는 1~80: {_N}")       # IP .10~.89: DHCP 풀(.100~)과 겹치지 않게
    _used: dict[str, int] = {}
    for _i in range(1, _N + 1):
        _sw = SWITCHES[1 + (_i - 1) % 9]                              # s2, s3, ..., s10 차례로
        _used[_sw] = _used.get(_sw, 0) + 1
        HOSTS.append(HostSpec(f"c{_i:02d}", "client", f"00:00:00:00:01:{_i:02x}", f"10.0.0.{9 + _i}",
                              20 + _used[_sw], _sw))
elif TOPO != "single":
    raise ValueError(f"LAB_TOPO는 single, multi, large 중 하나: {TOPO!r}")


def trunk_ports(sw: str) -> set[int]:
    """스위치끼리 잇는 포트. 여러 호스트가 함께 쓰므로 공격자 포트로 보거나 막으면 안 된다."""
    return {p for a, pa, b, pb in TRUNKS for s, p in ((a, pa), (b, pb)) if s == sw}


def by_name(name: str) -> HostSpec:
    for h in HOSTS:
        if h.name == name:
            return h
    raise KeyError(f"없는 호스트: {name}")


def by_role(role: str) -> list[HostSpec]:
    return [h for h in HOSTS if h.role == role]


def one(role: str) -> HostSpec:
    hs = by_role(role)
    if len(hs) != 1:
        raise ValueError(f"{role} 역할 호스트가 {len(hs)}개 (1개여야 함)")
    return hs[0]
