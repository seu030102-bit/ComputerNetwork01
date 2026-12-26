"""LLM 차단 해제 요청의 최종 검사 (15주차 보완).

2026-12-26 Gemini 실측에서 LLM이 공격 중인 공격자의 차단을 풀어 달라고 요청했다. LLM은 창 하나만
보는데, 위조 MAC 플러딩 중에도 공격자의 **진짜 MAC** 창은 조용해 보이기 때문이다. 그래서 해제는
LLM 판단만으로 하지 않고, 실시간 특징에서 아래를 모두 확인한 뒤에만 inbox로 보낸다.

  1. LLM이 본 창이 오래되지 않았다 (호출이 밀리면 과거 창으로 판단하게 됨)
  2. 그 대상(MAC·포트)에 최근 quiet초 동안 공격 신호가 없다
  3. 막힌 지 quiet초가 지났다 (사전 차단 직후에는 신호가 아직 창으로 집계되지 않음)
  4. 공격자를 특정할 수 없는 구간 신호(위조 MAC·DHCP 급증)도 최근 quiet초 동안 없다

신호 기준은 탐지 규칙보다 일부러 낮다. 못 푸는 쪽 실수는 만료(기본 300초)나 관리자 해제로 풀리지만,
잘못 푸는 쪽 실수는 공격을 다시 들여보낸다. 정상 대조 약 59분(6회)의 최댓값보다는 높게 잡았다.
"""

from __future__ import annotations

import os

from env.hosts import by_role

DEFAULT_QUIET_SEC = 10.0
MAX_WINDOW_AGE_SEC = 8.0      # 창이 끝난 시각 기준


def quiet_from_env() -> float:
    try:
        v = float(os.environ.get("LLM_RELEASE_QUIET_SEC", DEFAULT_QUIET_SEC))
    except ValueError:
        return DEFAULT_QUIET_SEC
    return v if v > 0 else DEFAULT_QUIET_SEC


def _n(feat: dict, key: str) -> int:
    return int(feat.get(key) or 0)


def attack_signal(feat: dict, legit_dhcp: set[str]) -> str | None:
    """해제를 막을 만한 신호가 있으면 이름, 없으면 None."""
    win = feat.get("win")
    if feat.get("type") == "feat_seg":
        if _n(feat, "new_src_macs") >= 3:           # 정상 최대 1
            return "new_src_macs"
        if _n(feat, "dhcp_chaddrs") >= 2 or _n(feat, "dhcp_discover") >= 3:
            return "dhcp_discover"
        return None
    if feat.get("type") != "feat_host":
        return None
    mac = ((feat.get("host") or {}).get("mac") or "").lower()
    if _n(feat, "arp_ip_conflicts") > 0:
        return "arp_conflict"
    if _n(feat, "arp_rep_unsolicited") > 0:
        return "arp_unsolicited"
    if mac not in legit_dhcp and (_n(feat, "dhcp_offer") or _n(feat, "dhcp_ack")):
        return "dhcp_server_msg"
    if _n(feat, "dns_resp") and mac not in {h.mac.lower() for h in by_role("gateway")}:
        return "dns_resp"
    if _n(feat, "http_req") >= (6 if win == 1 else 12):
        return "http_req"
    if _n(feat, "tcp_syn") >= (10 if win == 1 else 18):    # 정상 최대 6 / 16
        return "tcp_syn"
    if _n(feat, "dst_ports") >= 30 and _n(feat, "tcp_syn") >= 10:
        return "dst_ports"
    return None


class ReleaseGuard:
    """창이 나오는 즉시 observe(), LLM이 해제를 요청하면 why_refused()."""

    def __init__(self, quiet: float | None = None, legit_dhcp: set[str] | None = None):
        self.quiet = quiet_from_env() if quiet is None else quiet
        self.legit_dhcp = legit_dhcp if legit_dhcp is not None else {
            h.mac.lower() for h in by_role("dhcp_server")}
        self._mac: dict[str, tuple[float, str]] = {}
        self._port: dict[int, tuple[float, str]] = {}
        self._segment: tuple[float, str] | None = None
        self._blocked_since: dict[str | int, float] = {}

    @staticmethod
    def _end(feat: dict) -> float:
        # ts는 창이 끝난 시각 (data-format 2.2)
        return float(feat.get("ts") or 0)

    def observe(self, feat: dict) -> None:
        sig = attack_signal(feat, self.legit_dhcp)
        if sig is None:
            return
        at = (self._end(feat), sig)
        if feat.get("type") == "feat_host":
            host = feat.get("host") or {}
            if host.get("mac"):
                self._mac[host["mac"].lower()] = at
            if host.get("port") is not None:
                self._port[int(host["port"])] = at
        elif feat.get("port") is not None:
            self._port[int(feat["port"])] = at
        else:
            self._segment = at

    def note_blocked(self, macs: set[str], ports: set[int], now: float) -> None:
        """지금 막혀 있는 대상. 처음 보인 시각을 막힌 시각으로 본다."""
        current: set[str | int] = {m.lower() for m in macs} | {int(p) for p in ports}
        self._blocked_since = {k: self._blocked_since.get(k, now) for k in current}

    def why_refused(self, unblock: dict, feat: dict, now: float) -> str | None:
        """해제하면 안 되면 이유, 괜찮으면 None."""
        age = now - self._end(feat)
        if age > MAX_WINDOW_AGE_SEC:
            return f"{age:.0f}초 전 창으로 한 판단"
        mac = (unblock.get("mac") or "").lower()
        port = unblock.get("port")
        for key in (mac or None, int(port) if port is not None else None):
            since = self._blocked_since.get(key) if key is not None else None
            if since is not None and now - since < self.quiet:
                return f"막은 지 {max(0.0, now - since):.0f}초"
        checks = [self._segment, self._mac.get(mac) if mac else None,
                  self._port.get(int(port)) if port is not None else None]
        for hit in checks:
            if hit is not None and now - hit[0] < self.quiet:
                return f"{max(0.0, now - hit[0]):.0f}초 전 공격 신호({hit[1]})"
        return None
