"""실시간 LLM 탐지기: 특징 창 → 공격 판정 → block/unblock/hold.

LLM 호출이 실패하거나 검사에 걸리면 기존 규칙 탐지로 대체한다.
규칙이 이미 공격을 가리키는 창은 LLM이 정상이라고 해도 규칙 경보를 유지한다.
SDN은 이 모듈이 직접 건드리지 않고, 통과한 경보·해제 명령만 호출 쪽에 돌려준다.
"""

from __future__ import annotations

import json
import time
from collections import deque

from common.records import make
from env.hosts import HOSTS, by_role
from llm.analyst import default_model, make_client
from llm.client import RateLimiter, default_rpm
from llm.guard import check, parse_decision
from rules.detect import (
    ARP_UNSOLICITED_MIN, DHCP_STARVE_CHADDRS, DHCP_STARVE_DISCOVER,
    MAC_FLOOD_NEW_MACS, PER_DST_MIN, PORT_SCAN_DST_PORTS, PORT_SCAN_MIN_SYN,
    SYN_FLOOD_MAX_PORTS, SYN_FLOOD_TCP_SYN, Deduper, SlowRuleState, _host_alert, _seg_alert,
    half_open_syn, unsolicited_foreign,
)

SYSTEM = (
    "You are a detector for an isolated Mininet lab LAN. "
    "Input: one feature window ('now'), up to 5 earlier windows of the same host or segment "
    "('history', oldest first, only nonzero counters), 'last_60s' (totals over the last minute; "
    "dst_ports is the number of distinct ports, windows_with_new_macs counts 5-second windows), "
    "and 'normal_max', the largest values seen in 10 minutes of normal traffic. "
    "Slow attacks look small in one window, so always compare with history and last_60s. "
    "Reply with JSON only. "
    "What each attack looks like: "
    "arp_spoof: a host answers ARP nobody asked for (arp_rep_unsolicited) or claims an IP "
    "owned by another MAC (arp_ip_conflicts). "
    "dhcp_rogue: a host that is not the DHCP server sends dhcp_offer or dhcp_ack. "
    "dns_spoof: a host that is not the gateway (the only DNS server) sends dns_resp. "
    "dhcp_starve: different client MACs send DHCP DISCOVER and NEW ones keep coming window after "
    "window (new_src_macs stays above zero together with dhcp_discover), because the attacker uses "
    "each MAC once. Even 1 new MAC per second is an attack if it continues for 3 or more windows. "
    "Not an attack: several devices joining together. They appear in one burst (new_src_macs is "
    "large once, then zero) and the same MACs retry, so dhcp_discover stays but new_src_macs is "
    "zero. If you only see the first burst of 15 or fewer new MACs, decide normal and hold; the "
    "next window will tell. Prefer dhcp_starve over mac_flood when dhcp_discover is present. "
    "mac_flood: many never-seen source MACs (new_src_macs) without DHCP. "
    "port_scan: one host sends SYN to many different destination ports (dst_ports grows with "
    "tcp_syn). A slow scan has few ports per window but last_60s dst_ports far above normal_max. "
    "syn_flood: many SYN to one or very few ports (dst_ports small) and http_req stays near zero. "
    "http_flood: many http_req to one port; the SYNs belong to real requests. "
    "Values within normal_max are normal. ARP counters of zero mean it is not arp_spoof. "
    "A feat_seg window has no single attacker MAC: use action block with target mac null, port null; "
    "the controller finds the port. For feat_host the target is that host. "
    "Do not invent MAC or IP addresses that are not in the input. "
    "Never block the gateway or DHCP server. "
    "currently_blocked is true only when this window host or port is already blocked. "
    "If it is true and there are no attack signs, decide normal and action unblock. "
    "If it is false, do not unblock. "
    "Schema: {\"decision\":\"attack|normal\",\"attack\":\"arp_spoof|mac_flood|dhcp_rogue|"
    "dhcp_starve|port_scan|syn_flood|dns_spoof|http_flood|null\",\"confidence\":0-1,"
    "\"action\":\"block|unblock|hold\",\"target\":{\"mac\":string|null,\"port\":int|null},"
    "\"reason\":\"short Korean\"}."
)

# 정상 트래픽 10.7분(2026-12-23 대조 실험)에서 나온 최댓값. 규칙 임계치가 아니라 평소 수준이다.
NORMAL_MAX = {
    1: {"tcp_syn": 6, "http_req": 4, "arp_rep_unsolicited": 0, "arp_ip_conflicts": 0},
    5: {"tcp_syn": 12, "http_req": 6, "arp_rep_unsolicited": 0, "arp_ip_conflicts": 0},
}
HISTORY = 5
# 최근 60초 동안 정상 호스트 하나가 SYN을 보낸 서로 다른 포트 수의 최댓값 (2026-12-26 실험 60회)
NORMAL_PORTS_60S = 2
ASK_PORTS_60S = 10          # 이보다 많으면 창 하나가 조용해도 LLM에 묻는다
_HISTORY_KEYS = (
    "pkts", "arp_rep", "arp_rep_unsolicited", "arp_ip_conflicts", "dhcp_offer", "dhcp_ack",
    "dhcp_discover", "dhcp_chaddrs", "new_src_macs", "src_macs", "tcp_syn", "tcp_synack_in",
    "tcp_rst_in", "dst_ports", "dns_resp", "http_req",
)
# LLM에 물어볼 창을 고르는 낮은 기준(정상 최댓값 바로 위). 공격 판정은 LLM이 한다.
ASK_SEG_NEW_MACS = 3
ASK_SEG_CHADDRS = 2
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
    mac = ((feat.get("host") or {}).get("mac") or "").lower()
    if feat.get("type") == "feat_host":
        if _n(feat, "arp_ip_conflicts") > 0:
            score += 100 + _n(feat, "arp_ip_conflicts")
        unsol = unsolicited_foreign(feat)      # 자기 주소를 알린 응답은 뺌 (규칙과 같음)
        if unsol >= ARP_UNSOLICITED_MIN:
            score += 80 + unsol
        elif feat.get("win") == 5 and unsol > 0:
            score += 40 + unsol
        if ((_n(feat, "dhcp_offer") or _n(feat, "dhcp_ack"))
                and mac not in {h.mac.lower() for h in by_role("dhcp_server")}):
            score += 70
        per_dst = PER_DST_MIN * max(1, _n(feat, "dst_ips"))   # 규칙과 같이: 대상 한두 곳에 몰려야 한다
        if (_n(feat, "dst_ports") >= PORT_SCAN_DST_PORTS
                and _n(feat, "tcp_syn") >= PORT_SCAN_MIN_SYN and _n(feat, "dst_ports") >= per_dst):
            score += 60
        half_open = half_open_syn(feat)
        if (half_open >= SYN_FLOOD_TCP_SYN
                and _n(feat, "dst_ports") <= SYN_FLOOD_MAX_PORTS and half_open >= per_dst):
            score += 60
        if _n(feat, "dns_resp") > 0:
            # 게이트웨이의 응답은 정상이라 묻지 않는다(호출 한도 절약). 다른 호스트의 응답은 먼저 본다
            score += 0 if mac in _dns_servers() else 75
    else:
        if feat.get("win") == 1 and (
                _n(feat, "dhcp_discover") >= DHCP_STARVE_DISCOVER
                or _n(feat, "dhcp_chaddrs") >= DHCP_STARVE_CHADDRS):
            score += 90
        if feat.get("win") == 1 and _n(feat, "new_src_macs") >= MAC_FLOOD_NEW_MACS:
            score += 85
        if feat.get("win") == 5 and score == 0 and (
                _n(feat, "new_src_macs") >= ASK_SEG_NEW_MACS
                or _n(feat, "dhcp_chaddrs") >= ASK_SEG_CHADDRS):
            score += 45
    if feat.get("type") == "feat_host" and score < 55 and (
            _n(feat, "tcp_syn") > NORMAL_MAX[5 if feat.get("win") == 5 else 1]["tcp_syn"]
            or _n(feat, "http_req") > NORMAL_MAX[5 if feat.get("win") == 5 else 1]["http_req"]):
        score = 55
    if (feat.get("type") == "feat_host" and score < 55 and _n(feat, "dst_ports") >= 2
            and (feat.get("recent") or {}).get("dst_ports", 0) >= ASK_PORTS_60S):
        score = 55                      # 느린 스캔: 창 하나로는 정상처럼 보인다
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


def feature_payload(feat: dict, currently_blocked: bool = False,
                    history: list[dict] | None = None) -> dict:
    """LLM에 보낼 특징. extra·경로·원본 패킷은 뺀다.

    호스트 역할은 게이트웨이·DHCP 서버만 알려 준다. 예전에는 h4가 role=attacker로 들어가
    정답이 입력에 섞여 있었다.
    """
    now = {k: v for k, v in feat.items() if k not in ("extra", "v", "dst_port_values", "recent")}
    keep = {"now": now, "history": history or [],
            "last_60s": feat.get("recent") or {},
            "normal_max": {**NORMAL_MAX.get(feat.get("win"), {}),
                           "last_60s_dst_ports": NORMAL_PORTS_60S}}
    keep["currently_blocked"] = bool(currently_blocked)
    keep["lab_hosts"] = [
        {"role": h.role if h.role in ("gateway", "dhcp_server") else "host",
         "mac": h.mac, "ip": h.ip, "sw": h.sw, "port": h.port}
        for h in HOSTS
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
    sw = host.get("sw") or feat.get("sw")
    # 구간 경보는 스위치도 모를 수 있다 → 컨트롤러가 모든 스위치에서 포트를 찾는다
    attacker = {"mac": mac, "ip": ip, "sw": sw or ("s1" if mac or port is not None else None),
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
        self.slow_state = SlowRuleState()   # HTTP 플러드는 계속될 때만 (규칙과 같게)
        self.llm_dedup = Deduper()       # 규칙 대체 경보와 따로 센다
        self.legit_dhcp = {h.mac.lower() for h in by_role("dhcp_server")}
        self.last_query: dict[tuple, float] = {}
        self._past: dict[tuple, deque] = {}
        self._minute: dict[tuple, deque] = {}
        self.limiter = RateLimiter(default_rpm(getattr(self.client, "_provider", None)))

    def _rule_alert(self, feat: dict) -> dict | None:
        if feat.get("type") == "feat_host":
            return _host_alert(feat, self.legit_dhcp, self.dedup, self.slow_state,
                               legit_dns=_dns_servers())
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

    @staticmethod
    def _who(feat: dict) -> tuple:
        host = feat.get("host") or {}
        return (feat.get("type"), host.get("mac") or (feat.get("sw"), feat.get("port")),
                feat.get("win"))

    def remember(self, feat: dict) -> dict:
        """창이 나오는 순서대로 호출. 대기열에서 건너뛴 창도 history에는 남는다.

        5초 창에는 최근 60초 합계(recent)를 붙인 사본을 돌려준다.
        """
        if feat.get("type") not in ("feat_host", "feat_seg"):
            return feat
        who = self._who(feat)
        brief = {k: feat[k] for k in _HISTORY_KEYS if feat.get(k)}
        self._past.setdefault(who, deque(maxlen=60)).append((feat["ts"], brief))
        if feat.get("win") != 5:
            return feat
        minute = self._minute.setdefault(who, deque())
        minute.append((feat["ts"], brief, set(feat.get("dst_port_values") or ())))
        while minute[0][0] <= feat["ts"] - 60:
            minute.popleft()
        total = {k: sum(b.get(k, 0) for _, b, _ in minute)
                 for k in ("tcp_syn", "tcp_rst_in", "dhcp_discover", "new_src_macs",
                           "http_req", "dns_resp")}
        total["windows_with_new_macs"] = sum(b.get("new_src_macs", 0) > 0 for _, b, _ in minute)
        total["dst_ports"] = len(set().union(*(p for _, _, p in minute)))
        return {**feat, "recent": {k: v for k, v in total.items() if v}}

    def history(self, feat: dict) -> list[dict]:
        past = list(self._past.get(self._who(feat), ()))     # 다른 스레드가 덧붙일 수 있어 복사
        old = [(ts, b) for ts, b in past if ts < feat["ts"]][-HISTORY:]
        return [{"sec_ago": round(feat["ts"] - ts, 1), **b} for ts, b in old]

    def _ask(self, feat: dict, currently_blocked: bool = False) -> dict | None:
        if self.client is None:
            return None
        prompt = json.dumps(
            feature_payload(feat, currently_blocked, self.history(feat)), ensure_ascii=False)
        self.limiter.note(time.time())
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
            alert = _alert_from(feat, got, "llm")
            who = alert["attacker"]["mac"] or alert["attacker"]["port"]
            if not self.llm_dedup.allow((who, alert["attack"]), now):
                return {**empty, "source": "llm"}        # 같은 공격을 창마다 다시 알리지 않는다
            return {"alert": alert, "unblock": None,
                    "source": "llm", "fallback": False, "brief": window_brief(feat)}

        if rule_hit:
            alert = self._fallback_alert(feat)
            if alert:
                return {"alert": alert, "unblock": None, "source": "rule_fallback",
                        "fallback": True, "brief": window_brief(feat)}
        return {**empty, "source": "llm"}
