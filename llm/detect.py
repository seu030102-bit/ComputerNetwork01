"""실시간 LLM 탐지기: 특징 창 → 공격 판정 → block/unblock/hold.

LLM 호출이 실패하거나 검사에 걸리면 기존 규칙 탐지로 대체한다.
SDN은 이 모듈이 직접 건드리지 않고, 통과한 경보·해제 명령만 호출 쪽에 돌려준다.
"""

from __future__ import annotations

import json
import os
import time

from common.records import make
from env.hosts import by_role
from llm.analyst import make_client
from llm.guard import check, parse_decision
from rules.detect import Deduper, _host_alert, _seg_alert

SYSTEM = (
    "You are a detector for an isolated Mininet lab. "
    "Read one feature window and reply with JSON only. "
    "Do not invent MAC or IP addresses that are not in the input or the lab host list. "
    "Never block the gateway or DHCP server. "
    "Schema: {\"decision\":\"attack|normal\",\"attack\":\"arp_spoof|mac_flood|dhcp_rogue|"
    "dhcp_starve|port_scan|syn_flood|dns_spoof|null\",\"confidence\":0-1,"
    "\"action\":\"block|unblock|hold\",\"target\":{\"mac\":string|null,\"port\":int|null},"
    "\"reason\":\"short Korean\"}."
)
HOST_SIGNALS = (
    "arp_ip_conflicts", "arp_rep_unsolicited", "arp_rep", "dhcp_offer", "dhcp_ack",
    "dhcp_discover", "tcp_syn", "dst_ports", "dns_resp",
)
SEG_SIGNALS = ("new_src_macs", "dhcp_discover", "dhcp_chaddrs", "src_macs")
_SEQ = [0]


def should_query(feat: dict) -> bool:
    """조용한 창은 LLM에 보내지 않는다."""
    if int(feat.get("pkts") or 0) <= 0:
        return False
    keys = HOST_SIGNALS if feat.get("type") == "feat_host" else SEG_SIGNALS
    return any(int(feat.get(k) or 0) > 0 for k in keys) or int(feat.get("pkts") or 0) >= 8


def feature_payload(feat: dict) -> dict:
    """LLM에 보낼 특징. extra·경로·원본 패킷은 뺀다."""
    keep = {k: v for k, v in feat.items() if k not in ("extra", "v")}
    keep["lab_hosts"] = [
        {"role": h.role, "mac": h.mac, "ip": h.ip, "port": h.port}
        for h in by_role("client") + by_role("attacker")
        + by_role("gateway") + by_role("dhcp_server")
    ]
    return keep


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
        evidence={"llm_action": got["action"], "confidence": got["confidence"]},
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
            return _host_alert(feat, self.legit_dhcp, self.dedup)
        if feat.get("type") == "feat_seg":
            return _seg_alert(feat, self.dedup)
        return None

    def _ask(self, feat: dict) -> dict | None:
        if self.client is None:
            return None
        prompt = json.dumps(feature_payload(feat), ensure_ascii=False)
        try:
            resp = self.client.messages.create(
                model=os.environ.get("LLM_MODEL", "claude-haiku-5-5"),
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

    def feed(self, feat: dict) -> dict:
        """반환: {alert, unblock, source, fallback}."""
        empty = {"alert": None, "unblock": None, "source": "skip", "fallback": False}
        if feat.get("type") not in ("feat_host", "feat_seg"):
            return empty
        key = (
            ((feat.get("host") or {}).get("mac") or feat.get("port"), feat.get("win")),
        )
        now = feat.get("ts") or time.time()
        if not should_query(feat):
            return empty
        prev = self.last_query.get(key)
        if prev is not None and now - prev < 2.0:
            return empty
        self.last_query[key] = now

        got = self._ask(feat)
        if got is None:
            if not self.fallback:
                return {**empty, "source": "llm_fail"}
            alert = self._rule_alert(feat)
            if alert:
                alert = dict(alert)
                alert["evidence"] = {**(alert.get("evidence") or {}),
                                     "llm_fallback": True}
            return {"alert": alert, "unblock": None, "source": "rule_fallback",
                    "fallback": True}

        if got["action"] == "unblock":
            return {"alert": None, "unblock": {
                "cmd": "unblock", "mac": got["target"].get("mac"),
                "port": got["target"].get("port"),
                "reason": got.get("reason") or "llm unblock",
            }, "source": "llm", "fallback": False}

        if got["decision"] == "attack" and got["action"] == "block":
            return {"alert": _alert_from(feat, got, "llm"), "unblock": None,
                    "source": "llm", "fallback": False}
        return {**empty, "source": "llm"}
