"""경보 → 차단 대상 결정 (OS-Ken 불필요, 단위 테스트용).

data-format.md: SDN 차단은 endpoint의 mac/ip/sw/port 네 값만 본다.
- MAC이 있으면 eth_src 기준 drop (포트가 있으면 in_port도 같이 매칭)
- MAC이 없고 sw/port만 있으면(mac_flood, dhcp_starve) in_port 기준 drop
"""

from __future__ import annotations

import re

from common.records import endpoint, make, now

# OpenFlow 우선순위: table-miss=0, L2 학습=1, 차단은 그보다 높음
TO_CONTROLLER_PRIORITY = 5   # ARP·DHCP는 항상 컨트롤러로 (학습 흐름보다 높게)
DROP_PRIORITY = 100
PRE_DROP_PRIORITY = 110  # 사전 차단(ARP)이 사후 차단보다 우선
DEDUP_SEC = 10.0
# 사후 차단 흐름 기본 수명(초). 0이면 영구. expires_ts = now + 이 값
DEFAULT_BLOCK_TIMEOUT_SEC = 300.0

# Mininet s1 → datapath id (LanTopo 기본)
SW_TO_DPID = {"s1": 1, "s2": 2, "s3": 3}


def dpid_for(sw: str | None) -> int | None:
    if not sw:
        return None
    if sw in SW_TO_DPID:
        return SW_TO_DPID[sw]
    # "s10" / "10": Mininet은 스위치 이름의 숫자를 datapath id로 쓴다.
    # (예전에는 s1~s3만 알아서, 스위치가 4대 이상이면 s4부터 스위치 간 포트를 못 알아보고 정상 ARP를 버렸다)
    m = re.fullmatch(r"s?(\d+)", sw)
    return int(m[1]) if m else None


def block_spec(alert: dict) -> dict | None:
    """경보에서 OpenFlow drop에 쓸 명세를 뽑는다. 차단 불가면 None.

    반환 예:
      {"dpid": 1, "mac": "00:..:04", "port": 4, "match": "mac+port",
       "reason": "alert rule-000001 arp_spoof → drop eth_src=..,in_port=4"}
    """
    if alert.get("type") != "alert":
        return None
    atk = alert.get("attacker") or {}
    mac = atk.get("mac")
    port = atk.get("port")
    sw = atk.get("sw")
    dpid = dpid_for(sw) or 1  # sw 모르면 실험망 기본 s1

    if mac:
        kind = "mac+port" if port is not None else "mac"
        bits = [f"eth_src={mac}"]
        if port is not None:
            bits.append(f"in_port={port}")
        reason = (
            f"alert {alert.get('alert_id')} {alert.get('attack')} → drop "
            + ",".join(bits)
        )
        return {
            "dpid": dpid,
            "mac": mac.lower(),
            "port": port,
            "match": kind,
            "reason": reason,
            "target": endpoint(mac=mac, ip=atk.get("ip"), sw=sw or "s1", port=port),
        }

    if port is not None:
        reason = (
            f"alert {alert.get('alert_id')} {alert.get('attack')} → drop "
            f"in_port={port} (MAC 미상, 포트 차단)"
        )
        return {
            "dpid": dpid,
            "mac": None,
            "port": int(port),
            "match": "port",
            "reason": reason,
            "target": endpoint(mac=None, ip=atk.get("ip"), sw=sw or "s1", port=int(port)),
        }

    return None


def make_block_action(
    alert: dict,
    spec: dict,
    *,
    ok: bool,
    install_ms: float,
    ts: float | None = None,
    expires_ts: float | None = None,
) -> dict:
    return make(
        "action",
        ts=now() if ts is None else ts,
        action="block",
        target=spec["target"],
        alert_id=alert.get("alert_id"),
        reason=spec["reason"],
        expires_ts=expires_ts,
        ok=ok,
        install_ms=float(install_ms),
    )


def make_pre_drop_action(
    *,
    ip: str,
    mac: str,
    port: int | None,
    bound_mac: str,
    ok: bool = True,
    install_ms: float = 0.0,
    ts: float | None = None,
    sw: str = "s1",
) -> dict:
    """대응표와 안 맞는 ARP를 버렸을 때 남기는 action(pre_drop)."""
    reason = (
        f"pre_drop ARP {ip} claimed by {mac}, binding has {bound_mac}"
    )
    return make(
        "action",
        ts=now() if ts is None else ts,
        action="pre_drop",
        target=endpoint(mac=mac, ip=ip, sw=sw, port=port),
        alert_id=None,
        reason=reason,
        expires_ts=None,
        ok=ok,
        install_ms=float(install_ms),
    )


def make_unblock_action(
    *,
    mac: str | None,
    port: int | None = None,
    reason: str = "admin unblock",
    ok: bool = True,
    install_ms: float = 0.0,
    ts: float | None = None,
    alert_id: str | None = None,
    sw: str = "s1",
) -> dict:
    """잘못 차단된 호스트 복구(☆ 차단 해제)."""
    return make(
        "action",
        ts=now() if ts is None else ts,
        action="unblock",
        target=endpoint(mac=mac, ip=None, sw=sw, port=port),
        alert_id=alert_id,
        reason=reason,
        expires_ts=None,
        ok=ok,
        install_ms=float(install_ms),
    )


# 사후 차단에서 절대 막지 않는 인프라 역할(게이트웨이·DHCP 서버). 탐지기가 잘못 판정해도
# (예: AI가 정상 DHCP 서버를 가짜 서버로 봄) 망 전체가 멈추지 않게 한다.
PROTECTED_ROLES = ("gateway", "dhcp_server")


def infra_macs(hosts) -> set[str]:
    """호스트 목록(role·mac 속성)에서 보호 대상 인프라 MAC(소문자)."""
    return {h.mac.lower() for h in hosts if h.role in PROTECTED_ROLES}


def is_allowlisted(mac: str | None, allow: set[str]) -> bool:
    if not mac or not allow:
        return False
    return mac.lower() in allow


def dedup_key(spec: dict) -> tuple:
    return (spec.get("dpid"), spec.get("mac"), spec.get("port"), spec.get("match"))


class BlockDeduper:
    """같은 대상 차단은 DEDUP_SEC 안에 한 번만 기록/설치."""

    def __init__(self, window: float = DEDUP_SEC):
        self.window = window
        self._last: dict[tuple, float] = {}

    def allow(self, key: tuple | dict, ts: float) -> bool:
        if isinstance(key, dict):
            key = dedup_key(key)
        prev = self._last.get(key)
        if prev is not None and ts - prev < self.window:
            return False
        self._last[key] = ts
        return True

    def forget(self, match) -> int:
        """match(key)가 True인 기록을 지움(차단 해제 뒤 다시 차단할 수 있게)."""
        gone = [k for k in self._last if match(k)]
        for k in gone:
            del self._last[k]
        return len(gone)
