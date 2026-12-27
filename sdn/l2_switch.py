"""OS-Ken L2 학습 스위치 + 사후 차단 + ★사전 차단 (P4, OpenFlow 1.3).

- 사후: inbox 경보 → 공격자 MAC/포트 drop + action=block
- 사전: DHCP ACK로 IP-MAC-포트 표를 만들고, 표와 안 맞는 ARP 응답을 버림(pre_drop)

실행:
    SDN_INBOX=... SDN_ACTIONS=... SDN_DHCP_SERVERS=00:00:00:00:00:fd \\
      PYTHONPATH=<project> osken-manager sdn.l2_switch
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (CONFIG_DISPATCHER, MAIN_DISPATCHER,
                                       set_ev_cls)
from os_ken.lib.packet import arp as arp_mod
from os_ken.lib.packet import dhcp as dhcp_mod
from os_ken.lib.packet import ethernet, ipv4, packet, udp
from os_ken.ofproto import ofproto_v1_3

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.records import write  # noqa: E402
from env.hosts import HOSTS, SWITCHES, trunk_ports  # noqa: E402
from sdn.binding import BindingTable, normalize_chaddr  # noqa: E402
from sdn.inbox import read_new_records  # noqa: E402
from sdn.portwatch import SEGMENT_ATTACKS, PortWatch, with_port  # noqa: E402
from sdn.policy import (  # noqa: E402
    DEFAULT_BLOCK_TIMEOUT_SEC, DROP_PRIORITY, PRE_DROP_PRIORITY,
    TO_CONTROLLER_PRIORITY, dpid_for,
    BlockDeduper, block_spec, is_allowlisted, make_block_action,
    infra_macs, make_pre_drop_action, make_unblock_action,
)


# dhcp_starve 경보를 받고도 공격 포트를 못 가릴 때 다시 보는 시간.
# 버려진 MAC이 되기까지 6초(portwatch.DHCP_ABANDON_SEC) + 저속 공격이 근거를 채울 여유
PENDING_SEC = 10.0


def _dhcp_message_type(pkt) -> int | None:
    """Return DHCP option 53 when a DHCP request/reply packet is present."""
    try:
        ip_p = pkt.get_protocol(ipv4.ipv4)
        udp_p = pkt.get_protocol(udp.udp)
        dhcp_p = pkt.get_protocol(dhcp_mod.dhcp)
        if not (ip_p and udp_p and dhcp_p):
            return None
        if udp_p.src_port not in (67, 68) and udp_p.dst_port not in (67, 68):
            return None
        opts = getattr(getattr(dhcp_p, "options", None), "option_list", None) or []
        for opt in opts:
            if getattr(opt, "tag", None) not in (53, getattr(dhcp_mod, "DHCP_MESSAGE_TYPE_OPT", 53)):
                continue
            value = getattr(opt, "value", None)
            if isinstance(value, (bytes, bytearray)) and value:
                return int(value[0])
            if isinstance(value, int):
                return value
            return None
    except Exception:  # noqa: BLE001
        return None
    return None


def _admin_inbox() -> Path:
    """대시보드가 쓰는 관리자 명령 파일. 경보 inbox와 달리 해제 명령만 받는다."""
    return Path(os.environ.get("SDN_ADMIN_INBOX", str(ROOT / "data" / "sdn" / "admin.jsonl")))


def _loc(dpid: int, port: int):
    """대응표에 넣을 위치. s1은 예전처럼 포트 번호만, 다른 스위치는 (dpid, 포트)."""
    return port if dpid == 1 else (dpid, port)


def _default_inbox() -> Path:
    return Path(os.environ.get("SDN_INBOX", str(ROOT / "data" / "sdn" / "inbox.jsonl")))


def _default_actions() -> Path:
    return Path(os.environ.get("SDN_ACTIONS", str(ROOT / "data" / "sdn" / "actions.jsonl")))


def _parse_mac_set(env_name: str) -> set[str]:
    raw = os.environ.get(env_name, "")
    return {m.strip().lower() for m in raw.split(",") if m.strip()}


class L2Switch(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}       # dpid -> {mac: port}
        self.datapaths = {}         # dpid -> datapath
        self._blocked = {}          # (dpid, mac|None, port|None) -> 만료 시각(0=영구)
        self._pre_blocked = {}      # (dpid, mac, port) -> 만료 시각 (pre_drop ARP 흐름)
        self._pre_ips = {}          # mac -> 그 MAC이 충돌을 낸 IP들 (해제 때 잘못 배운 표 정리)
        self._dedup = BlockDeduper()
        self.portwatch = PortWatch(known_macs=[h.mac for h in HOSTS])
        # 스위치 간 연결 포트. 다른 스위치에서 이미 검사한 패킷이 지나므로 검사·추적·차단에서 뺀다
        self._trunks = {dpid_for(sw): trunk_ports(sw) for sw in SWITCHES}
        self._pending: list[tuple[float, dict]] = []   # (기한, 포트를 기다리는 dhcp_starve 경보)
        self._pre_dedup = BlockDeduper()
        self._inbox = _default_inbox()
        self._actions_path = _default_actions()
        self._actions_fh = None
        self._allow = _parse_mac_set("SDN_ALLOWLIST")
        # 사후 차단에서만 면제(사전 차단 ARP 검사는 그대로 받음: 이더넷 발신지 위조 방지)
        self._protected = infra_macs(HOSTS)
        self._dhcp_servers = _parse_mac_set("SDN_DHCP_SERVERS") or {"00:00:00:00:00:fd"}
        self._block_timeout = float(os.environ.get(
            "SDN_BLOCK_TIMEOUT", str(DEFAULT_BLOCK_TIMEOUT_SEC)))
        self.bindings = BindingTable(legit_dhcp=self._dhcp_servers)
        # 게이트웨이·DHCP 서버는 MAC뿐 아니라 포트까지 미리 등록 (공격자가 먼저 주장해도 충돌)
        for h in HOSTS:
            if h.role in ("gateway", "dhcp_server"):
                self.bindings.set_binding(h.ip, h.mac, _loc(dpid_for(h.sw), h.port),
                                          source="static")
        # 0이면 아무것도 막지 않고 전달만 한다. 차단이 있을 때와 없을 때의 피해를 비교하는 실험용(eval/run_impact.sh)
        self._enforce = os.environ.get("SDN_ENFORCE", "1") != "0"
        self._stop = threading.Event()
        self._watcher = threading.Thread(target=self._watch_inbox, daemon=True)
        self._watcher.start()
        self.logger.info(
            "inbox=%s actions=%s dhcp=%s allow=%s timeout=%s",
            self._inbox, self._actions_path, sorted(self._dhcp_servers),
            sorted(self._allow) or "-", self._block_timeout)

    # ── OpenFlow 기본 ──────────────────────────────────────────

    def add_flow(self, dp, priority, match, actions, buffer_id=None, hard_timeout=0):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        kw = dict(datapath=dp, priority=priority, match=match, instructions=inst,
                  hard_timeout=hard_timeout)
        if buffer_id is not None:
            kw["buffer_id"] = buffer_id
        dp.send_msg(parser.OFPFlowMod(**kw))

    def add_drop_flow(self, dp, match, hard_timeout=0, priority=DROP_PRIORITY):
        """actions 빈 목록 = drop."""
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [])]
        dp.send_msg(parser.OFPFlowMod(
            datapath=dp, priority=priority, match=match,
            instructions=inst, hard_timeout=hard_timeout,
            command=ofp.OFPFC_ADD))

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def features_handler(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        self.datapaths[dp.id] = dp
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, 0, match, actions)
        # ARP·DHCP는 학습 전달 흐름이 생긴 뒤에도 항상 컨트롤러가 봐야 사전 차단이 동작한다.
        # (학습 흐름 1 < 이 흐름 5 < 사후 차단 100 < pre_drop 110)
        to_ctrl = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, TO_CONTROLLER_PRIORITY, parser.OFPMatch(eth_type=0x0806), to_ctrl)
        for port in (67, 68):
            self.add_flow(dp, TO_CONTROLLER_PRIORITY, parser.OFPMatch(
                eth_type=0x0800, ip_proto=17, udp_dst=port), to_ctrl)
        self.logger.info("switch %s 연결됨", dp.id)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        src, dst = eth.src, eth.dst

        if self._is_blocked(dp.id, src, in_port):
            return

        # ★ 사전 차단: DHCP 학습 + 충돌 ARP drop
        dhcp_type = _dhcp_message_type(pkt)
        if self._handle_dhcp(pkt, src, in_port, dhcp_type):
            pass  # 학습만, 포워딩은 계속
        if self._handle_arp_pre_drop(dp, pkt, src, in_port):
            return  # 패킷 버림

        seen_at = time.time()
        if not self._is_trunk(dp.id, in_port):
            self.portwatch.seen(seen_at, dp.id, in_port, src)
            if dhcp_type in (1, 3):  # DISCOVER, REQUEST (클라이언트가 보낸 것)
                self.portwatch.seen_dhcp(seen_at, dp.id, in_port, src)
        self.mac_to_port.setdefault(dp.id, {})
        self.mac_to_port[dp.id][src] = in_port

        out_port = self.mac_to_port[dp.id].get(dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofp.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            self.add_flow(dp, 1, match, actions,
                          buffer_id=msg.buffer_id if msg.buffer_id != ofp.OFP_NO_BUFFER else None)
            if msg.buffer_id != ofp.OFP_NO_BUFFER:
                return

        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        dp.send_msg(parser.OFPPacketOut(
            datapath=dp, buffer_id=msg.buffer_id, in_port=in_port,
            actions=actions, data=data))

    def _is_trunk(self, dpid, port) -> bool:
        return port in self._trunks.get(dpid, ())

    def _expire(self, now: float | None = None) -> None:
        """만료된 차단 기록 제거. 스위치의 drop 흐름은 hard_timeout으로 같이 사라진다."""
        now = time.time() if now is None else now
        for table in (self._blocked, self._pre_blocked):
            for k in [k for k, exp in table.items() if exp and exp <= now]:
                del table[k]

    def _is_blocked(self, dpid, mac, in_port) -> bool:
        self._expire()
        mac = (mac or "").lower()
        return any(k in self._blocked for k in (
            (dpid, mac, None), (dpid, None, in_port), (dpid, mac, in_port)))

    # ── ★ 사전 차단 ────────────────────────────────────────────

    def _handle_dhcp(self, pkt, src_mac: str, in_port: int,
                     msg_type: int | None = None) -> bool:
        """DHCP ACK면 대응표 갱신. 처리했으면 True. 파싱 실패는 무시."""
        try:
            ip_p = pkt.get_protocol(ipv4.ipv4)
            udp_p = pkt.get_protocol(udp.udp)
            dhcp_p = pkt.get_protocol(dhcp_mod.dhcp)
            if not (ip_p and udp_p and dhcp_p):
                return False
            if udp_p.src_port not in (67, 68) and udp_p.dst_port not in (67, 68):
                return False
            # 서버 MAC이 legit 목록에 있을 때만 ACK 신뢰
            if self._dhcp_servers and src_mac.lower() not in self._dhcp_servers:
                return False
            msg_type = _dhcp_message_type(pkt) if msg_type is None else msg_type
            if msg_type != 5:  # ACK
                return False
            yi = getattr(dhcp_p, "yiaddr", None) or "0.0.0.0"
            if isinstance(yi, (bytes, bytearray)):
                yi = ".".join(str(b) for b in yi)
            client_mac = normalize_chaddr(getattr(dhcp_p, "chaddr", None))
            if not client_mac:
                return False                  # 클라이언트를 모르면 서버 MAC을 묶지 않는다
            # ACK는 서버 포트에서 들어오므로 클라이언트 포트는 모름 → 첫 ARP에서 채운다
            b = self.bindings.learn_dhcp_ack(
                str(yi), client_mac, None, server_mac=src_mac.lower())
            if b:
                self.logger.info("binding DHCP ACK %s -> %s port=%s",
                                 b.ip, b.mac, b.port)
                return True
        except Exception:  # noqa: BLE001
            self.logger.debug("DHCP 파싱 건너뜀", exc_info=True)
        return False

    def _handle_arp_pre_drop(self, dp, pkt, src_mac: str, in_port: int) -> bool:
        """충돌 ARP(요청·응답 모두)면 drop flow + pre_drop 기록 후 True(포워딩 금지).

        판정과 drop은 ARP 본문이 아니라 실제 이더넷 발신 MAC(src_mac)과 in_port를 기준으로 한다.
        이더넷 발신 MAC과 ARP 본문 발신 MAC이 다르면 위조로 보고 이더넷 쪽(진짜 발신자)을 막는다.
        """
        if not self._enforce or self._is_trunk(dp.id, in_port):
            return False                    # 보낸 쪽 스위치의 입구에서 이미 검사함
        arp_p = pkt.get_protocol(arp_mod.arp)
        if arp_p is None or arp_p.opcode not in (arp_mod.ARP_REQUEST, arp_mod.ARP_REPLY):
            return False
        ip = arp_p.src_ip
        if not ip or ip == "0.0.0.0":
            return False                    # ARP probe(발신 IP 없음)는 주장이 아님
        real = src_mac.lower()
        body = (arp_p.src_mac or src_mac).lower()
        if is_allowlisted(real, self._allow):
            self.bindings.observe_arp_reply(ip, real, _loc(dp.id, in_port))
            return False

        if body != real:
            result, bound = "conflict", self.bindings.get(ip)
            why = f"ARP 본문 MAC {body} != 이더넷 발신 {real}"
        else:
            result = self.bindings.observe_arp_reply(ip, real, _loc(dp.id, in_port))
            bound = self.bindings.get(ip)
            why = None
        if result != "conflict":
            return False

        bound_mac = bound.mac if bound else "?"
        ts = time.time()
        mac = real
        self._pre_ips.setdefault(mac, set()).add(ip)
        key = ("pre", dp.id, ip, mac)
        if not self._pre_dedup.allow(key, ts):
            return True  # 이미 처리 — 계속 버림

        t0 = time.time()
        err = None
        try:
            match = dp.ofproto_parser.OFPMatch(
                in_port=in_port, eth_src=mac, eth_type=0x0806)
            timeout = int(self._block_timeout) if self._block_timeout > 0 else 0
            self.add_drop_flow(dp, match, hard_timeout=timeout,
                               priority=PRE_DROP_PRIORITY)
            self._pre_blocked[(dp.id, mac, in_port)] = ts + timeout if timeout else 0
            ok = True
        except Exception as exc:  # noqa: BLE001
            ok = False
            err = str(exc)
            self.logger.exception("pre_drop 설치 실패")

        install_ms = (time.time() - t0) * 1000.0
        act = make_pre_drop_action(
            ip=ip, mac=mac, port=in_port, bound_mac=bound_mac,
            ok=ok, install_ms=install_ms, ts=ts, sw=f"s{dp.id}")
        if why:
            act["reason"] = act["reason"] + f" ({why})"
        if err:
            act["reason"] = act["reason"] + f" ({err})"
        self._write_action(act)
        self.logger.info("pre_drop ok=%s %s (%.1fms)", ok, act["reason"], install_ms)
        return True

    # ── 사후 차단 ───────────────────────────────────────────────

    def _dpids(self, sw: str | None = None) -> list[int]:
        """구간 경보가 볼 스위치. 경보에 스위치가 없으면 연결된 스위치 전부."""
        d = dpid_for(sw)
        return [d] if d else (sorted(self.datapaths) or [1])

    def block_from_alert(self, alert: dict) -> dict | None:
        if not self._enforce:
            return None
        atk = alert.get("attacker") or {}
        if (alert.get("attack") in SEGMENT_ATTACKS and atk.get("port") is None
                and not atk.get("mac")):
            # 구간 경보는 포트가 비어 있다 → packet_in으로 본 실제 입구 포트로 채움.
            # 공격자가 여러 스위치에 있으면 포트도 여럿일 수 있다.
            now = time.time()
            starve = alert.get("attack") == "dhcp_starve"
            found = []
            for dpid in self._dpids(atk.get("sw")):
                port = self.portwatch.suspect_dhcp(now, dpid) if starve else None
                if port is None:
                    port = self.portwatch.suspect(now, dpid, skip_dhcp=starve)
                if port is not None:
                    found.append((dpid, port))
            if not found and starve:
                # 정상 기기의 재요청을 기다려야 구분된다 → 잠시 보류하고 _watch_inbox가 다시 본다
                if not any(a is alert for _, a in self._pending):
                    self._pending.append((now + PENDING_SEC, alert))
                    self.logger.info("구간 경보 %s: 포트 근거를 최대 %.0f초 기다림",
                                     alert.get("alert_id"), PENDING_SEC)
                return None
            if not found:
                self.logger.warning("구간 경보 %s: 위조 MAC 집중 포트를 못 찾음",
                                    alert.get("alert_id"))
            else:
                done = [self._block_one(with_port(alert, port, sw=f"s{dpid}"))
                        for dpid, port in found]
                return next((a for a in done if a), None)
        return self._block_one(alert)

    def _block_one(self, alert: dict) -> dict | None:
        """대상(MAC 또는 포트)이 정해진 경보 하나를 막는다."""
        spec = block_spec(alert)
        if spec is None:
            self.logger.warning("차단 불가(대상 MAC/포트 없음): %s",
                                alert.get("alert_id"))
            return None

        if is_allowlisted(spec.get("mac"), self._allow):
            self.logger.info("허용목록 — 차단 생략: %s", spec.get("mac"))
            return None
        if is_allowlisted(spec.get("mac"), self._protected):
            self.logger.warning("인프라(게이트웨이·DHCP 서버) — 차단 생략: %s (%s %s)",
                                spec.get("mac"), alert.get("detector"), alert.get("attack"))
            return None

        ts = float(alert.get("ts") or time.time())
        if not self._dedup.allow(spec, ts):
            self.logger.info("중복 차단 건너뜀: %s", spec["reason"])
            return None

        dpid = spec["dpid"]
        dp = self.datapaths.get(dpid)
        t0 = time.time()
        ok = False
        err = None
        timeout = int(self._block_timeout) if self._block_timeout > 0 else 0
        expires = (ts + self._block_timeout) if timeout else None

        if dp is None:
            err = f"switch dpid={dpid} 미연결"
        else:
            try:
                self._install_drop(dp, spec, hard_timeout=timeout)
                if spec["match"] == "mac":
                    key = (dpid, spec["mac"], None)
                elif spec["match"] == "port":
                    key = (dpid, None, spec["port"])
                else:
                    key = (dpid, spec["mac"], spec["port"])
                self._blocked[key] = time.time() + timeout if timeout else 0
                ok = True
            except Exception as exc:  # noqa: BLE001
                err = str(exc)
                self.logger.exception("drop 설치 실패")

        install_ms = (time.time() - t0) * 1000.0
        reason = spec["reason"] if ok else f"{spec['reason']} ({err})"
        spec = {**spec, "reason": reason}
        action = make_block_action(
            alert, spec, ok=ok, install_ms=install_ms, expires_ts=expires)
        self._write_action(action)
        self.logger.info("block ok=%s %s (%.1fms)", ok, reason, install_ms)
        return action

    def _install_drop(self, dp, spec: dict, hard_timeout: int = 0) -> None:
        parser = dp.ofproto_parser
        kw = {}
        if spec.get("mac"):
            kw["eth_src"] = spec["mac"]
        if spec.get("port") is not None and spec["match"] in ("port", "mac+port"):
            kw["in_port"] = int(spec["port"])
        match = parser.OFPMatch(**kw)
        self.add_drop_flow(dp, match, hard_timeout=hard_timeout)

    def _write_action(self, action: dict) -> None:
        self._actions_path.parent.mkdir(parents=True, exist_ok=True)
        if self._actions_fh is None:
            self._actions_fh = open(self._actions_path, "a", encoding="utf-8")
        write(self._actions_fh, action)

    # ── ☆ 차단 해제 / 복구 ─────────────────────────────────────

    def unblock(self, *, mac: str | None = None, port: int | None = None,
                reason: str = "admin unblock", dpid: int | None = None) -> dict:
        """차단 해제: 해당 MAC/포트의 drop·pre_drop 흐름 삭제, 차단표·중복 기록·잘못 배운 표 정리."""
        mac = mac.lower() if mac else None
        if dpid is None:        # 막혀 있는 스위치를 찾아 모두 푼다 (없으면 s1)
            where = sorted({k[0] for t in (self._blocked, self._pre_blocked) for k in t
                            if (mac is not None and k[1] == mac)
                            or (port is not None and k[2] == port)}) or [1]
            for d in where[:-1]:
                self.unblock(mac=mac, port=port, reason=reason, dpid=d)
            dpid = where[-1]
        dp = self.datapaths.get(dpid)
        t0 = time.time()
        ok = False
        err = None
        if dp is None:
            err = f"switch dpid={dpid} 미연결"
        else:
            try:
                def hit(k_mac, k_port):
                    # MAC을 주면 그 MAC의 모든 차단, 포트를 주면 그 포트의 모든 차단
                    return ((mac is not None and k_mac == mac)
                            or (port is not None and k_port == port))
                gone = [k for k in self._blocked if k[0] == dpid and hit(k[1], k[2])]
                pre_gone = [k for k in self._pre_blocked if k[0] == dpid and hit(k[1], k[2])]
                for k in gone:
                    self._delete_drop(dp, mac=k[1], port=k[2], priority=DROP_PRIORITY)
                    del self._blocked[k]
                for k in pre_gone:
                    self._delete_drop(dp, mac=k[1], port=k[2], priority=PRE_DROP_PRIORITY,
                                      arp=True)
                    del self._pre_blocked[k]
                # 같은 대상이 곧바로 다시 막히지 않게 중복 기록과 잘못 배운 대응표를 정리
                macs = {k[1] for k in gone + pre_gone if k[1]} | ({mac} if mac else set())
                self._dedup.forget(lambda k: k[1] in macs or (port is not None and k[2] == port))
                self._pre_dedup.forget(lambda k: k[3] in macs)
                ips = set()
                for m in macs:
                    ips |= self._pre_ips.pop(m, set())
                self.bindings.forget_learned(ips)
                ok = True
            except Exception as exc:  # noqa: BLE001
                err = str(exc)
                self.logger.exception("unblock 실패")

        install_ms = (time.time() - t0) * 1000.0
        rsn = reason if ok else f"{reason} ({err})"
        act = make_unblock_action(
            mac=mac, port=port, reason=rsn, ok=ok, install_ms=install_ms, sw=f"s{dpid}")
        self._write_action(act)
        self.logger.info("unblock ok=%s mac=%s port=%s", ok, mac, port)
        return act

    def _delete_drop(self, dp, *, mac: str | None, port: int | None,
                     priority: int = DROP_PRIORITY, arp: bool = False) -> None:
        """설치할 때와 같은 match·우선순위의 흐름을 정확히(strict) 삭제."""
        ofp, parser = dp.ofproto, dp.ofproto_parser
        kw = {}
        if mac:
            kw["eth_src"] = mac
        if port is not None:
            kw["in_port"] = int(port)
        if arp:
            kw["eth_type"] = 0x0806
        if not kw:
            return
        dp.send_msg(parser.OFPFlowMod(
            datapath=dp, command=ofp.OFPFC_DELETE_STRICT, priority=priority,
            out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
            match=parser.OFPMatch(**kw)))

    def _retry_pending(self) -> None:
        """보류한 DHCP 고갈 경보: 공격 포트가 드러나면 막고, 끝내 안 드러나면 막지 않는다."""
        if not self._pending:
            return
        now, waiting = time.time(), self._pending
        self._pending = []
        for i, (until, alert) in enumerate(waiting):
            found = [(d, p) for d in self._dpids((alert.get("attacker") or {}).get("sw"))
                     if (p := self.portwatch.suspect_dhcp(now, d)) is not None]
            if found:
                for d, p in found:
                    self._block_one(with_port(alert, p, sw=f"s{d}"))
                return              # 같은 공격의 나머지 보류 경보는 버린다
            if now < until:
                self._pending.append((until, alert))
            else:
                self.logger.info("구간 경보 %s: 공격 포트가 드러나지 않아 막지 않음",
                                 alert.get("alert_id"))

    # ── inbox tail ─────────────────────────────────────────────

    def _watch_inbox(self) -> None:
        path = self._inbox
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(exist_ok=True)
        offset = path.stat().st_size
        admin = _admin_inbox()
        admin_offset = admin.stat().st_size if admin.exists() else 0
        while not self._stop.is_set():
            try:
                self._expire()
                self._retry_pending()
                offset, recs = read_new_records(path, offset)
                for rec in recs:
                    if rec.get("cmd") == "unblock":
                        self.unblock(
                            mac=rec.get("mac"),
                            port=rec.get("port"),
                            reason=rec.get("reason") or "admin unblock")
                    elif rec.get("type") == "alert":
                        self.block_from_alert(rec)
                if admin.exists():
                    admin_offset, recs = read_new_records(admin, admin_offset)
                    for rec in recs:
                        if rec.get("cmd") == "unblock" and (rec.get("mac") or rec.get("port") is not None):
                            self.unblock(mac=rec.get("mac"), port=rec.get("port"),
                                         reason=rec.get("reason") or "admin unblock")
            except FileNotFoundError:
                path.touch(exist_ok=True)
            except Exception:  # noqa: BLE001
                self.logger.exception("inbox 감시 오류")
            self._stop.wait(0.2)
