"""SDN이 이미 막은 대상 추적 → 실시간 경보 억제 (P2, 13주차).

P4 제안(단톡 11/30): 이미 block / pre_drop 된 대상은 만료·unblock 전까지 live 탐지에서
경보를 다시 내지 않는다. 미러 포트는 스위치가 drop하기 **전** 패킷을 복사하므로,
차단 뒤에도 공격자 패킷이 캡처돼 같은 경보가 10초마다 반복되던 문제(12주차 README 참고)를 없앱니다.

controller가 쓰는 actions.jsonl(data-format 2.5)을 따라 읽으며 상태를 유지합니다.

| action | 억제 범위 | 언제까지 |
|---|---|---|
| block (MAC 있음) | 그 MAC이 공격자인 **모든** 경보 | expires_ts (null이면 unblock까지) |
| block (포트만) | 그 포트가 공격자 포트인 모든 경보 | 〃 |
| pre_drop | 그 MAC의 **arp_spoof** 경보만 (ARP만 버리므로 다른 공격은 계속 경보) | expires_ts, null이면 ts + SDN_BLOCK_TIMEOUT(기본 300초) |
| unblock | 해당 MAC/포트 억제 해제 | – |

ok=false 인 action(설치 실패)과 live 시작 전에 기록된 action(지난 실험)은 무시합니다.

live.py(RuleBridge)에서의 처리:
  - 같은 (공격자, 공격)으로 이미 경보를 냈다면 → 억제, `alerts_suppressed.jsonl`에만 남김
  - 아직 경보를 안 냈는데 이미 막혀 있다면(사전 차단이 탐지보다 빠른 경우) → 첫 경보 1개는
    `alerts_rule.jsonl`에 기록(`evidence.already_blocked`), SDN inbox로는 보내지 않음.
    그래야 대시보드에 공격이 보이고 P5 평가에서 탐지로 셉니다.
표준 라이브러리만 씁니다.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path

INF = math.inf


def default_ttl() -> float:
    try:
        v = float(os.environ.get("SDN_BLOCK_TIMEOUT", "300"))
    except ValueError:
        v = 300.0
    return v if v > 0 else INF


class BlockState:
    def __init__(self, actions: Path, since: float | None = None, ttl: float | None = None):
        self.path = Path(actions)
        self.since = since
        self.ttl = default_ttl() if ttl is None else ttl
        self.offset = 0
        self.mac_until: dict[str, float] = {}   # 모든 공격 억제
        self.port_until: dict[int, float] = {}  # 포트 전체 억제
        self.arp_until: dict[str, float] = {}   # arp_spoof만 억제 (pre_drop)
        self.applied = 0

    # ------------------------------------------------------------ 읽기
    def poll(self) -> int:
        """새로 추가된 완전한 줄만 반영. 반영한 action 수."""
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return 0
        if size < self.offset:          # 파일이 비워짐(: > actions.jsonl) → 처음부터
            self.offset = 0
        if size == self.offset:
            return 0
        with open(self.path, "rb") as fh:
            fh.seek(self.offset)
            chunk = fh.read(size - self.offset)
        end = chunk.rfind(b"\n")
        if end < 0:
            return 0                    # 아직 덜 쓰인 줄
        self.offset += end + 1
        n = 0
        for line in chunk[:end].splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if self.apply(rec):
                n += 1
        return n

    # ------------------------------------------------------------ 상태 갱신
    def apply(self, act: dict) -> bool:
        if act.get("type") != "action" or not act.get("ok", False):
            return False
        ts = float(act.get("ts") or 0)
        if self.since is not None and ts < self.since:
            return False
        tgt = act.get("target") or {}
        mac = (tgt.get("mac") or "").lower() or None
        port = tgt.get("port")
        kind = act.get("action")
        exp = act.get("expires_ts")
        if kind == "block":
            until = INF if exp is None else float(exp)
            if mac:
                self.mac_until[mac] = max(until, self.mac_until.get(mac, 0))
            elif port is not None:
                self.port_until[int(port)] = max(until, self.port_until.get(int(port), 0))
            else:
                return False
        elif kind == "pre_drop":
            if not mac:
                return False
            until = ts + self.ttl if exp is None else float(exp)
            self.arp_until[mac] = max(until, self.arp_until.get(mac, 0))
        elif kind == "unblock":
            if mac:
                self.mac_until.pop(mac, None)
                self.arp_until.pop(mac, None)
            if port is not None and not mac:
                self.port_until.pop(int(port), None)
            if mac and port is not None:
                self.port_until.pop(int(port), None)
        else:
            return False
        self.applied += 1
        return True

    # ------------------------------------------------------------ 판정
    def why_suppressed(self, alert: dict, now: float) -> str | None:
        """억제해야 하면 사유 문자열, 아니면 None."""
        atk = alert.get("attacker") or {}
        mac = (atk.get("mac") or "").lower() or None
        port = atk.get("port")
        if mac and self.mac_until.get(mac, 0) > now:
            return f"block mac={mac}"
        if port is not None and self.port_until.get(int(port), 0) > now:
            return f"block port={port}"
        if mac and alert.get("attack") == "arp_spoof" and self.arp_until.get(mac, 0) > now:
            return f"pre_drop mac={mac}"
        return None

    def watched(self, now: float) -> tuple[set[str], set[int]]:
        """지금 차단·사전 차단 중인 MAC과 포트."""
        macs = {m for m, until in self.mac_until.items() if until > now}
        macs |= {m for m, until in self.arp_until.items() if until > now}
        ports = {p for p, until in self.port_until.items() if until > now}
        return macs, ports
