"""LLM 탐지·대응 출력 검사. 통과한 명령만 SDN inbox로 보낸다."""

from __future__ import annotations

import json
import re

from common.records import ATTACKS
from env.hosts import HOSTS

ACTIONS = ("block", "unblock", "hold")
DECISIONS = ("attack", "normal")
SEGMENT = ("mac_flood", "dhcp_starve")
INFRA_MACS = {h.mac.lower() for h in HOSTS if h.role in ("gateway", "dhcp_server")}
KNOWN_MACS = {h.mac.lower() for h in HOSTS}
KNOWN_IPS = {h.ip for h in HOSTS}
_MAC_RE = re.compile(r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}(?![0-9a-fA-F:])")
_IP_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")


def parse_decision(text: str) -> dict | None:
    """모델 응답에서 판정 JSON을 꺼낸다. 형식이 아니면 None."""
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return None
    try:
        d = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    if not isinstance(d, dict):
        return None
    return d


def _ids_in(obj) -> set[str]:
    text = json.dumps(obj, ensure_ascii=False).lower()
    return set(_MAC_RE.findall(text)) | set(_IP_RE.findall(text))


def allowed_ids(feat: dict) -> set[str]:
    """이 특징 창과 실험망 정의에 실제로 있는 MAC·IP."""
    ids = set(KNOWN_MACS) | set(KNOWN_IPS)
    host = feat.get("host") or {}
    for key in ("mac", "ip"):
        val = host.get(key)
        if val:
            ids.add(str(val).lower() if key == "mac" else str(val))
    if feat.get("port") is not None:
        ids.add(str(feat["port"]))
    return ids


def check(decision: dict, feat: dict) -> tuple[dict | None, str]:
    """판정을 검사한다. 통과하면 (정규화된 dict, ""), 실패하면 (None, 이유)."""
    if decision.get("decision") not in DECISIONS:
        return None, "decision"
    action = decision.get("action")
    if action not in ACTIONS:
        return None, "action"
    try:
        confidence = float(decision.get("confidence"))
    except (TypeError, ValueError):
        return None, "confidence"
    if not 0.0 <= confidence <= 1.0:
        return None, "confidence"

    invented = _ids_in(decision) - allowed_ids(feat)
    invented -= {str(feat.get("port"))} if feat.get("port") is not None else set()
    if invented:
        return None, "invented_id"

    attack = decision.get("attack")
    if decision["decision"] == "attack":
        if attack not in ATTACKS or attack == "normal":
            return None, "attack"
    else:
        attack = None
        if action == "block":
            return None, "normal_block"

    target = decision.get("target") or {}
    if not isinstance(target, dict):
        return None, "target"
    mac = target.get("mac")
    port = target.get("port")
    if isinstance(mac, str):
        mac = mac.lower()
    if port is not None:
        try:
            port = int(port)
        except (TypeError, ValueError):
            return None, "port"

    feat_mac = ((feat.get("host") or {}).get("mac") or "")
    feat_mac = feat_mac.lower() or None
    feat_port = (feat.get("host") or {}).get("port")
    if feat.get("type") == "feat_seg":
        feat_port = feat.get("port")
        feat_mac = None

    if action in ("block", "unblock"):
        if mac is None and port is None:
            mac, port = feat_mac, feat_port
        if mac and feat_mac and mac != feat_mac:
            return None, "target_mismatch"
        if port is not None and feat_port is not None and int(port) != int(feat_port):
            return None, "target_mismatch"
        if mac in INFRA_MACS:
            return None, "infra"
        if mac is None and port is None and not (
                action == "block" and feat.get("type") == "feat_seg" and attack in SEGMENT):
            # 위조 MAC 공격의 구간 창은 대상이 원래 비어 있다. 포트는 컨트롤러가 찾는다
            return None, "no_target"

    return {
        "decision": decision["decision"],
        "attack": attack,
        "confidence": confidence,
        "action": action,
        "target": {"mac": mac, "port": port},
        "reason": str(decision.get("reason") or "")[:200],
    }, ""
