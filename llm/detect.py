"""실시간 LLM 탐지기: 특징 창 → 공격 판정 → block/unblock/hold.

LLM 호출이 실패하거나 검사에 걸리면 기존 규칙 탐지로 대체한다.
규칙이 이미 공격을 가리키는 창은 LLM이 정상이라고 해도 규칙 경보를 유지한다.
SDN은 이 모듈이 직접 건드리지 않고, 통과한 경보·해제 명령만 호출 쪽에 돌려준다.
"""

from __future__ import annotations

import json
import time

from common.records import make
from env.hosts import by_role
from llm.analyst import default_model, make_client
from llm.guard import check, parse_decision
from rules.detect import (
    ARP_UNSOLICITED_MIN, DHCP_STARVE_CHADDRS, DHCP_STARVE_DISCOVER,
    MAC_FLOOD_NEW_MACS, PORT_SCAN_DST_PORTS, PORT_SCAN_MIN_SYN,
    SYN_FLOOD_MAX_PORTS, SYN_FLOOD_TCP_SYN, Deduper, _host_alert, _seg_alert,
)

SYSTEM = (
    "You are a detector for an isolated Mininet lab. "
    "Read one feature window and reply with JSON only. "
    "Do not invent MAC or IP addresses that are not in the input or the lab host list. "
    "Never block the gateway or DHCP server. "
    "Decision rules: "
    "if arp_ip_conflicts > 0, decide attack arp_spoof and action block for that window host; "
    "if win==5 and arp_rep_unsolicited >= 5, decide attack arp_spoof and action block; "
    "if a non-DHCP-server host sends dhcp_offer or dhcp_ack, decide dhcp_rogue and block; "
    "do not unblock a host or port that still shows these attack signals. "
    "currently_blocked is true only when this window host or port is already blocked. "
    "If currently_blocked is true and the window has no attack signals, "
    "decide normal and action unblock for that host or port. "
    "If currently_blocked is false, do not unblock. "
    "Schema: {\"decision\":\"attack|normal\",\"attack\":\"arp_spoof|mac_flood|dhcp_rogue|"
    "dhcp_starve|port_scan|syn_flood|dns_spoof|http_flood|null\",\"confidence\":0-1,"
    "\"action\":\"block|unblock|hold\",\"target\":{\"mac\":string|null,\"port\":int|null},"
    "\"reason\":\"short Korean\"}."
)
_SEQ = [0]


def _n(feat: dict, key: str) -> int:
    return int(feat.get(key) or 0)


def _dns_servers() -> set[str]:
    return {h.mac.lower() for h in by_role("gateway")}


def rule_peek(feat: dict, legit_dhcp: set[str] | None = None) -> dict | None:
    """이 창에서 규칙이 경보를 내는지 본다. 중복 억제 상태는 바꾸지 않는다."""
    dhcp = legit_dhcp if legit_dhcp is not None else {
        h.mac.lower() for h in by_role("dhcp_server")
    }
    dedup = Deduper()
    if feat.get("type") == "feat_host":
        return _host_alert(feat, dhcp, dedup, legit_dns=_dns_servers())
    if feat.get("type") == "feat_seg":
        return _seg_alert(feat, dedup)
    return None


def suspicion_score(feat: dict) -> int:
    """LLM이 먼저 봐야 할수록 큰 값. 0이면 조용한 창."""
    if feat.get("type") not in ("feat_host", "feat_seg"):
        return 0
    if _n(feat, "pkts") <= 0 and feat.get("type") == "feat_host":
        return 0
    score = 0
    if feat.get("type") == "feat_host":
        if _n(feat, "arp_ip_conflicts") > 0:
            score += 100 + _n(feat, "arp_ip_conflicts")
        if _n(feat, "arp_rep_unsolicited") >= ARP_UNSOLICITED_MIN:
            score += 80 + _n(feat, "arp_rep_unsolicited")
        elif feat.get("win") == 5 and _n(feat, "arp_rep_unsolicited") > 0:
            score += 40 + _n(feat, "arp_rep_unsolicited")
        if _n(feat, "dhcp_offer") or _n(feat, "dhcp_ack"):
            score += 70
        if (_n(feat, "dst_ports") >= PORT_SCAN_DST_PORTS
                and _n(feat, "tcp_syn") >= PORT_SCAN_MIN_SYN):
            score += 60
        if (_n(feat, "tcp_syn") >= SYN_FLOOD_TCP_SYN
                and _n(feat, "dst_ports") <= SYN_FLOOD_MAX_PORTS):
            score += 60
        if _n(feat, "dns_resp") > 0:
            score += 20
    else:
        if feat.get("win") == 1 and (
                _n(feat, "dhcp_discover") >= DHCP_STARVE_DISCOVER
                or _n(feat, "dhcp_chaddrs") >= DHCP_STARVE_CHADDRS):
            score += 90
        if feat.get("win") == 1 and _n(feat, "new_src_macs") >= MAC_FLOOD_NEW_MACS:
            score += 85
    if score and feat.get("win") == 5:
        score += 10
    return score


def should_query(feat: dict) -> bool:
    """규칙에 가까운 의심 창만 LLM에 보낸다."""
    return suspicion_score(feat) > 0


# 차단된 대상의 조용한 창. 공격 창보다는 낮고, dns_resp 창보다는 높다.
WATCHED_RECOVERY_SCORE = 50


def queue_priority(feat: dict, watched: bool = False) -> int:
    """라이브 큐 우선순위. 차단 뒤 회복 창을 잡음 창보다 먼저 본다."""
    score = suspicion_score(feat)
    if watched and score == 0:
        return WATCHED_RECOVERY_SCORE
    return score


def watched_target(feat: dict, watch_macs: set[str] | None,
                   watch_ports: set[int] | None) -> bool:
    """이미 차단된 대상의 창이면 회복·해제 판단을 위해 본다."""
    host = feat.get("host") or {}
    mac = (host.get("mac") or "").lower()
    port = host.get("port") if feat.get("type") == "feat_host" else feat.get("port")
    if mac and watch_macs and mac in watch_macs:
        return True
    if port is not None and watch_ports and int(port) in watch_ports:
        return True
    return False


def feature_payload(feat: dict, currently_blocked: bool = False) -> dict:
    """LLM에 보낼 특징. extra·경로·원본 패킷은 뺀다."""
    keep = {k: v for k, v in feat.items() if k not in ("extra", "v")}
    keep["currently_blocked"] = bool(currently_blocked)
    keep["lab_hosts"] = [
        {"role": h.role, "mac": h.mac, "ip": h.ip, "port": h.port}
        for h in by_role("client") + by_role("attacker")
        + by_role("gateway") + by_role("dhcp_server")
    ]
    return keep


def window_brief(feat: dict) -> str:
    """로그용 창 요약. 경로·원본 패킷은 넣지 않는다."""
    host = feat.get("host") or {}
    mac = host.get("mac") or "-"
    port = host.get("port") if feat.get("type") == "feat_host" else feat.get("port")
    return (f"mac={mac} port={port} win={feat.get('win')} "
            f"pkts={_n(feat, 'pkts')} conflicts={_n(feat, 'arp_ip_conflicts')} "
            f"unsol={_n(feat, 'arp_rep_unsolicited')} syn={_n(feat, 'tcp_syn')}")


def _alert_from(feat: dict, got: dict, source: str) -> dict:
    _SEQ[0] += 1
    host = feat.get("host") or {}
    mac = got["target"].get("mac") or host.get("mac")
    port = got["target"].get("port")
    if port is None:
        port = host.get("port") if feat.get("type") == "feat_host" else feat.get("port")
    ip = host.get("ip") if mac and host.get("mac") == mac else None
    attacker = {"mac": mac, "ip": ip, "sw": host.get("sw") or feat.get("sw") or "s1",
                "port": port}
    attack = got["attack"]
    return make(
        "alert", ts=time.time(), alert_id=f"llm-{_SEQ[0]:06d}",
        detector="llm", source=source, attack=attack, score=got["confidence"],
        attacker=attacker, victim=None, feature_ts=feat["ts"], win=feat["win"],
        summary=got.get("reason") or f"LLM이 {attack}로 판정",
        evidence={"llm_action": got["action"], "confidence": got["confidence"],
                  "window": window_brief(feat)},
    )


class LlmDetector:
    def __init__(self, client=None, fallback: bool = True):
        self.client = client if client is not None else make_client()
        self.fallback = fallback
        self.dedup = Deduper()
        self.legit_dhcp = {h.mac.lower() for h in by_role("dhcp_server")}
        self.last_query: dict[tuple, float] = {}

    def _rule_alert(self, feat: dict) -> dict | None:
        if feat.get("type") == "feat_host":
            return _host_alert(feat, self.legit_dhcp, self.dedup, legit_dns=_dns_servers())
        if feat.get("type") == "feat_seg":
            return _seg_alert(feat, self.dedup)
        return None

    def _fallback_alert(self, feat: dict) -> dict | None:
        if not self.fallback:
            return None
        alert = self._rule_alert(feat)
        if not alert:
            return None
        alert = dict(alert)
        alert["evidence"] = {**(alert.get("evidence") or {}),
                             "llm_fallback": True,
                             "window": window_brief(feat)}
        return alert

    def _ask(self, feat: dict, currently_blocked: bool = False) -> dict | None:
        if self.client is None:
            return None
        prompt = json.dumps(
            feature_payload(feat, currently_blocked), ensure_ascii=False)
        try:
            resp = self.client.messages.create(
                model=default_model(),
                max_tokens=300, system=SYSTEM,
                messages=[{"role": "user", "content": prompt}])
            text = "".join(getattr(b, "text", "") for b in resp.content)
        except Exception:  # noqa: BLE001
            return None
        raw = parse_decision(text)
        if raw is None:
            return None
        got, _why = check(raw, feat)
        return got

    def feed(self, feat: dict, watch_macs: set[str] | None = None,
             watch_ports: set[int] | None = None) -> dict:
        """반환: {alert, unblock, source, fallback, brief}."""
        empty = {"alert": None, "unblock": None, "source": "skip",
                 "fallback": False, "brief": window_brief(feat)}
        if feat.get("type") not in ("feat_host", "feat_seg"):
            return empty
        watched = watched_target(feat, watch_macs, watch_ports)
        if not should_query(feat) and not watched:
            return empty
        key = (
            ((feat.get("host") or {}).get("mac") or feat.get("port"), feat.get("win")),
        )
        now = feat.get("ts") or time.time()
        prev = self.last_query.get(key)
        if prev is not None and now - prev < 2.0:
            return empty
        self.last_query[key] = now

        rule_hit = rule_peek(feat, self.legit_dhcp) is not None
        got = self._ask(feat, currently_blocked=watched)
        if got is None:
            alert = self._fallback_alert(feat)
            if alert:
                return {"alert": alert, "unblock": None, "source": "rule_fallback",
                        "fallback": True, "brief": window_brief(feat)}
            return {**empty, "source": "llm_fail"}

        if got["action"] == "unblock":
            if rule_hit:
                alert = self._fallback_alert(feat)
                if alert:
                    return {"alert": alert, "unblock": None,
                            "source": "rule_fallback", "fallback": True,
                            "brief": window_brief(feat)}
                return {**empty, "source": "llm"}
            if not watched:
                return {**empty, "source": "llm"}
            return {"alert": None, "unblock": {
                "cmd": "unblock", "mac": got["target"].get("mac"),
                "port": got["target"].get("port"),
                "reason": got.get("reason") or "llm unblock",
            }, "source": "llm", "fallback": False, "brief": window_brief(feat)}

        if got["decision"] == "attack" and got["action"] == "block":
            return {"alert": _alert_from(feat, got, "llm"), "unblock": None,
                    "source": "llm", "fallback": False, "brief": window_brief(feat)}

        if rule_hit:
            alert = self._fallback_alert(feat)
            if alert:
                return {"alert": alert, "unblock": None, "source": "rule_fallback",
                        "fallback": True, "brief": window_brief(feat)}
        return {**empty, "source": "llm"}
