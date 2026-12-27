"""규칙 기반 탐지기 (P4).

실험 폴더의 features_1s.jsonl / features_5s.jsonl 을 읽어 공격을 판정하고
alerts_rule.jsonl 을 만듭니다. 형식은 docs/data-format.md 2.4.

    python3 rules/detect.py data/runs/<run_id>

규칙:
  R1 arp_conflict    : feat_host.arp_ip_conflicts > 0
  R2 arp_unsolicited : 5초 기준 또는 30초 누적 미요청 ARP 응답
  R3 mac_flood       : feat_seg.new_src_macs ≥ 임계치 (1초/5초창), DHCP 신호 없을 때
  R4 dhcp_rogue      : 정상 dhcp_servers가 아닌 MAC이 dhcp_offer/ack 전송
  R5 dhcp_starve     : feat_seg.dhcp_discover 또는 dhcp_chaddrs 급증 (1초창)
  R6 port_scan       : feat_host.dst_ports ≥ 임계치 또는 60초 목적지 포트 누적
  R7 syn_flood       : feat_host.tcp_syn 높고 dst_ports 낮음
  R8 dns_spoof       : 정상 DNS 서버가 아닌 MAC이 DNS 응답 전송
  R9 http_flood      : feat_host.http_req 급증 (1초/5초창)

같은 (공격자, 공격)은 10초에 한 번만 경보(data-format 2.4).
임계치는 w11_lab 데이터(정상 대비)로 잡았습니다.
"""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.features import legit_dns_from_meta  # noqa: E402
from common.records import make, read, write  # noqa: E402

# 임계치 (w11_lab: 정상 dst_ports≤24, tcp_syn≤16 / 공격은 훨씬 큼)
ARP_UNSOLICITED_MIN = 5
MAC_FLOOD_NEW_MACS = 15
DHCP_STARVE_DISCOVER = 15   # 1초창; 정상은 0, starve p90≈27
DHCP_STARVE_CHADDRS = 5     # 1초창; 정상 0, starve p90≈9
PORT_SCAN_DST_PORTS = 40    # 정상 max 24, 스캔은 수백~1000
PORT_SCAN_MIN_SYN = 15      # SYN flood 피해자(dst_ports↑·tcp_syn↓) 오탐 완화
SYN_FLOOD_TCP_SYN = 25      # 정상 max 16, flood 공격자 p50≈32
SYN_FLOOD_MAX_PORTS = 5     # 소수 포트로 SYN 폭주 (스캔과 구분)
SYN_FLOOD_SLOW_TCP_SYN = 18 # 5초 창: 새 정상 대조 max 12, 저속 SYN 실측 min 21
MAC_FLOOD_5S_NEW_MACS = 40  # 저속 플러딩: 5초 동안 새 출발지 MAC
PORT_SCAN_SLOW_WINDOW_SEC = 60.0
PORT_SCAN_SLOW_UNIQUE_PORTS = 40
PORT_SCAN_SLOW_MIN_SYN = 35
HTTP_FLOOD_REQ = 20         # 1초 창
HTTP_FLOOD_5S_REQ = 15      # 5초 창: 저속 플러드
# HTTP 플러드는 서비스를 막으려는 공격이라 계속된다. 실제 브라우저는 페이지를 열 때 잠깐 몰아 보낸다.
# 그래서 위 기준을 넘은 창이 여러 개 이어질 때만 알린다: 1초 창은 10초 안에 5개, 5초 창은 30초 안에 4개.
# 차단을 끈 실험망 플러드는 1초 창 20초 동안 14~20개가 기준을 넘었다. 실제 캡처 41시간에서는 1초 창 3개,
# 5초 창 2개가 가장 많았다(부록 R). 대신 탐지가 늦어진다: 빠른 플러드 약 5초, 저속(초당 4개) 약 20초.
HTTP_SUSTAIN_1S = (5, 10.0)
HTTP_SUSTAIN_5S = (4, 30.0)
# 목적지 한 곳당 평균. 폭주·스캔은 대상 한두 곳에 몰리고, 실제 웹 탐색·P2P는 수십 곳에 몇 개씩 흩어진다.
# 실험 공격 창은 모두 대상 1~3곳(SYN 6개/곳 이상), 실제 사용자 캡처의 오탐 창은 9~65곳(2.8개/곳 이하) (부록 P)
PER_DST_MIN = 5
DEDUP_SEC = 10.0
HTTP_RETRY_SEC = 60.0


def unsolicited_foreign(r: dict) -> int:
    """요청 없는 ARP 응답 중 자기(등록된) 주소가 아닌 것을 알린 수. 옛 기록에는 _own이 없어 전부 센다."""
    return max(0, int(r.get("arp_rep_unsolicited") or 0) - int(r.get("arp_rep_unsolicited_own") or 0))


def half_open_syn(r: dict) -> int:
    """연결을 맺지 못한 SYN 수 = SYN − 맺어진 연결. 정상 브라우저는 맺고, SYN 플러드는 맺지 않는다
    (RFC 4987). 옛 기록에는 tcp_handshakes가 없어 SYN 전부를 센다."""
    return max(0, int(r.get("tcp_syn") or 0) - int(r.get("tcp_handshakes") or 0))


class Deduper:
    def __init__(self, window: float = DEDUP_SEC):
        self.window = window
        self.last: dict[tuple, float] = {}

    def allow(self, key: tuple, ts: float) -> bool:
        prev = self.last.get(key)
        if prev is not None and ts - prev < self.window:
            return False
        self.last[key] = ts
        return True


class SlowRuleState:
    """짧은 창에서는 약하게 보이는 ARP·포트 스캔 신호를 누적한다."""

    def __init__(self, window: float = PORT_SCAN_SLOW_WINDOW_SEC,
                 unique_ports: int = PORT_SCAN_SLOW_UNIQUE_PORTS,
                 min_syn: int = PORT_SCAN_SLOW_MIN_SYN,
                 arp_window: float = 30.0, arp_replies: int = 5):
        self.window = window
        self.unique_ports = unique_ports
        self.min_syn = min_syn
        self._ports: dict[str, deque[tuple[float, set[int], int]]] = defaultdict(deque)
        self.arp_window = arp_window
        self.arp_replies = arp_replies
        self._arp: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._http: dict[tuple[str, int], deque[float]] = defaultdict(deque)

    def http_sustained(self, r: dict) -> int:
        """HTTP 플러드 기준을 넘은 창(r)을 기록하고, 정해진 기간 안에 그런 창이 충분히 모였으면 그 수를 돌려준다."""
        win = int(r.get("win") or 1)
        need, span = HTTP_SUSTAIN_1S if win == 1 else HTTP_SUSTAIN_5S
        ts = float(r["ts"])
        q = self._http[(self._host_key(r), win)]
        q.append(ts)
        while q and ts - q[0] >= span:
            q.popleft()
        return len(q) if len(q) >= need else 0

    @staticmethod
    def _host_key(r: dict) -> str:
        host = r.get("host") or {}
        return str(host.get("mac") or host.get("ip") or "").lower()

    def arp_evidence(self, r: dict) -> dict | None:
        if r.get("win") != 5:
            return None
        key = self._host_key(r)
        count = unsolicited_foreign(r)
        if not key or count <= 0:
            return None
        ts = float(r["ts"])
        q = self._arp[key]
        q.append((ts, count))
        while q and ts - q[0][0] > self.arp_window:
            q.popleft()
        total = sum(n for _, n in q)
        if total < self.arp_replies:
            return None
        return {"rolling_window_s": self.arp_window,
                "rolling_arp_rep_unsolicited": total,
                "threshold_arp_rep_unsolicited": self.arp_replies}

    def port_scan_evidence(self, r: dict) -> dict | None:
        if r.get("win") != 1:
            return None
        key = self._host_key(r)
        if not key:
            return None
        try:
            ports = {int(p) for p in r.get("dst_port_values", []) if 1 <= int(p) <= 65535}
        except (TypeError, ValueError):
            ports = set()
        if not ports:
            return None

        ts = float(r["ts"])
        q = self._ports[key]
        q.append((ts, ports, int(r.get("tcp_syn") or 0)))
        while q and ts - q[0][0] > self.window:
            q.popleft()
        observed = set().union(*(entry[1] for entry in q)) if q else set()
        syns = sum(entry[2] for entry in q)
        if len(observed) < self.unique_ports or syns < self.min_syn:
            return None
        return {"rolling_window_s": self.window,
                "rolling_unique_dst_ports": len(observed),
                "rolling_tcp_syn": syns,
                "threshold_unique_ports": self.unique_ports,
                "threshold_tcp_syn": self.min_syn}


def _load_meta(run_dir: Path) -> dict:
    f = run_dir / "meta.json"
    if not f.exists():
        return {}
    return json.loads(f.read_text(encoding="utf-8"))


def detect(run_dir: Path) -> None:
    feats = []
    for w in (1, 5):
        f = run_dir / f"features_{w}s.jsonl"
        if f.exists():
            feats += list(read(f))
    if not feats:
        sys.exit(f"특징 파일 없음: {run_dir} (먼저 capture/extract.py 실행)")
    feats.sort(key=lambda r: r["ts"])

    meta = _load_meta(run_dir)
    legit_dhcp = {m.lower() for m in (meta.get("dhcp_servers") or [])}
    legit_dns = legit_dns_from_meta(meta)

    dedup = Deduper()
    slow_state = SlowRuleState()
    n = 0
    out = run_dir / "alerts_rule.jsonl"
    with open(out, "w", encoding="utf-8") as fh:
        for r in feats:
            alert = None
            if r["type"] == "feat_host":
                alert = _host_alert(r, legit_dhcp, dedup, slow_state, legit_dns)
            elif r["type"] == "feat_seg":
                alert = _seg_alert(r, dedup)
            if alert:
                write(fh, alert)
                n += 1
    print(f"[detect] {out.name}: 경보 {n}개")


def _host_alert(r: dict, legit_dhcp: set[str], dedup: Deduper,
                slow_state: SlowRuleState | None = None,
                legit_dns: set[str] | None = None):
    host = r["host"]
    mac = (host.get("mac") or "").lower()

    # R1: ARP 충돌
    if r.get("arp_ip_conflicts", 0) > 0:
        if dedup.allow(("arp_spoof", mac), r["ts"]):
            return _mk(r, host, "arp_conflict", attack="arp_spoof", score=1.0,
                       summary=f"{mac}가 다른 호스트의 IP를 사칭(ARP 충돌)",
                       evidence={"arp_ip_conflicts": r["arp_ip_conflicts"],
                                 "arp_rep_unsolicited": r.get("arp_rep_unsolicited", 0)})

    # R2: 미요청 ARP 응답 다발 (5초 창). 등록된 자기 주소를 알린 응답은 빼고 센다
    unsol = unsolicited_foreign(r)
    if r.get("win") == 5 and unsol >= ARP_UNSOLICITED_MIN:
        if dedup.allow(("arp_spoof", mac), r["ts"]):
            return _mk(r, host, "arp_unsolicited", attack="arp_spoof", score=0.8,
                       summary=f"{mac}가 요청 없는 ARP 응답을 {unsol}회 전송",
                       evidence={"arp_rep_unsolicited": r.get("arp_rep_unsolicited", 0),
                                 "arp_rep_unsolicited_own": r.get("arp_rep_unsolicited_own", 0)})

    # R2b: 저속 ARP 응답 (5초 특징 창을 30초 동안 누적)
    if slow_state is not None:
        evidence = slow_state.arp_evidence(r)
        if evidence and dedup.allow(("arp_spoof", mac), r["ts"]):
            return _mk(r, host, "arp_unsolicited_slow", attack="arp_spoof", score=0.9,
                       summary=f"{mac}가 {evidence['rolling_window_s']:.0f}초 동안 "
                               f"요청 없는 ARP 응답 {evidence['rolling_arp_rep_unsolicited']}회 전송",
                       evidence=evidence)

    # R4: 가짜 DHCP 서버 (정상 목록에 없는 MAC이 OFFER/ACK)
    offers = int(r.get("dhcp_offer") or 0) + int(r.get("dhcp_ack") or 0)
    if offers > 0 and mac and mac not in legit_dhcp:
        if dedup.allow(("dhcp_rogue", mac), r["ts"]):
            return _mk(r, host, "dhcp_rogue", attack="dhcp_rogue", score=1.0,
                       summary=f"{mac}가 정상 DHCP 목록 밖에서 "
                               f"OFFER/ACK {offers}회 전송",
                       evidence={"dhcp_offer": r.get("dhcp_offer", 0),
                                 "dhcp_ack": r.get("dhcp_ack", 0),
                                 "legit_dhcp_servers": sorted(legit_dhcp)})

    # R8: DNS 스푸핑. 서버 목록을 모르면(legit_dns=None) 판단하지 않는다.
    dns_resp = int(r.get("dns_resp") or 0)
    if legit_dns is not None and dns_resp > 0 and mac and mac not in legit_dns:
        if dedup.allow(("dns_spoof", mac), r["ts"]):
            return _mk(r, host, "dns_rogue_resp", attack="dns_spoof", score=1.0,
                       summary=f"{mac}가 정상 DNS 서버가 아닌데 DNS 응답 {dns_resp}회 전송",
                       evidence={"dns_resp": dns_resp,
                                 "legit_dns_servers": sorted(legit_dns)})

    dst_ports = int(r.get("dst_ports") or 0)
    tcp_syn = int(r.get("tcp_syn") or 0)

    # R9: HTTP 플러드. 요청마다 연결을 새로 맺어 SYN도 많으므로 R7보다 먼저 본다.
    http_req = int(r.get("http_req") or 0)
    dst_ips = max(1, int(r.get("dst_ips") or 0))
    # 5초 창(저속)은 요청마다 새 연결을 맺는 경우만 본다. 연결 하나로 요청을 이어 보내는 브라우저
    # (keep-alive)는 5초에 수십 개도 보낸다(부록 P). 빠른 플러드는 1초 기준이 연결과 무관하게 잡는다
    slow_ok = r.get("win") == 1 or min(http_req, tcp_syn) >= HTTP_FLOOD_5S_REQ
    if (http_req >= (HTTP_FLOOD_REQ if r.get("win") == 1 else HTTP_FLOOD_5S_REQ)
            and http_req >= PER_DST_MIN * dst_ips and slow_ok):
        # 상태가 없으면(한 창만 보는 rule_peek) 이 창만으로 판단한다
        sustained = slow_state.http_sustained(r) if slow_state is not None else 1
        if sustained and dedup.allow(("http_flood", mac), r["ts"]):
            need, span = HTTP_SUSTAIN_1S if r.get("win") == 1 else HTTP_SUSTAIN_5S
            return _mk(r, host, "http_flood", attack="http_flood", score=1.0,
                       summary=f"{mac}가 {r.get('win')}초 동안 HTTP 요청 {http_req}개 전송 "
                               f"(최근 {span:g}초 동안 기준을 넘은 창 {sustained}개)",
                       evidence={"http_req": http_req, "tcp_syn": tcp_syn,
                                 "dst_ports": dst_ports, "sustained_windows": sustained,
                                 "sustain_span_s": span, "sustain_need": need})
        # 연결 대부분이 실제 요청으로 이어졌으면 같은 창을 syn_flood로 다시 경보하지 않는다.
        if http_req * 2 >= tcp_syn:
            return None

    # R6: 포트 스캔 (목적지 포트 폭증 + SYN도 어느 정도)
    if (dst_ports >= PORT_SCAN_DST_PORTS and tcp_syn >= PORT_SCAN_MIN_SYN
            and dst_ports >= PER_DST_MIN * dst_ips):
        if dedup.allow(("port_scan", mac), r["ts"]):
            return _mk(r, host, "port_scan", attack="port_scan", score=1.0,
                       summary=f"{mac}가 목적지 포트 {dst_ports}개로 스캔",
                       evidence={"dst_ports": dst_ports, "tcp_syn": tcp_syn,
                                 "tcp_rst_in": r.get("tcp_rst_in", 0)})

    # 차단된 HTTP 플러드는 요청이 끊기고 SYN 재시도만 미러에 남는다. 같은 공격을 syn_flood로 또 알리지 않는다.
    http_retry = r["ts"] - dedup.last.get(("http_flood", mac), float("-inf")) < HTTP_RETRY_SEC

    # R7: SYN flood (맺지 못한 SYN 많음 + 포트 소수 → 스캔과 구분)
    half_open = half_open_syn(r)
    if (not http_retry and half_open >= SYN_FLOOD_TCP_SYN
            and dst_ports <= SYN_FLOOD_MAX_PORTS and half_open >= PER_DST_MIN * dst_ips):
        if dedup.allow(("syn_flood", mac), r["ts"]):
            return _mk(r, host, "syn_flood", attack="syn_flood", score=1.0,
                       summary=f"{mac}가 SYN {tcp_syn}개 "
                               f"(포트 {dst_ports}개) 전송",
                       evidence={"tcp_syn": tcp_syn, "tcp_handshakes": r.get("tcp_handshakes", 0),
                                 "dst_ports": dst_ports, "dst_ips": r.get("dst_ips", 0)})

    # R7b: 저속 SYN flood. 5초 창에서 기존 단일창 기준(25)을 넘지 않는
    # 공격을 검증된 정상 대조와 분리한다. 큰 임계치는 기존 R7이 담당한다.
    if (not http_retry and r.get("win") == 5 and half_open >= SYN_FLOOD_SLOW_TCP_SYN
            and dst_ports <= SYN_FLOOD_MAX_PORTS and half_open >= PER_DST_MIN * dst_ips):
        if dedup.allow(("syn_flood", mac), r["ts"]):
            return _mk(r, host, "syn_flood_slow", attack="syn_flood", score=0.9,
                       summary=f"{mac}가 5초 동안 SYN {tcp_syn}개 "
                               f"(포트 {dst_ports}개) 전송",
                       evidence={"window_s": 5, "tcp_syn": tcp_syn,
                                 "tcp_handshakes": r.get("tcp_handshakes", 0),
                                 "threshold_tcp_syn": SYN_FLOOD_SLOW_TCP_SYN,
                                 "dst_ports": dst_ports,
                                 "dst_ips": r.get("dst_ips", 0)})

    # R6b: 저속 포트 스캔 (1초 창의 실제 목적지 포트 집합을 60초까지 누적)
    if slow_state is not None:
        evidence = slow_state.port_scan_evidence(r)
        slow_key = mac or str(host.get("ip") or "")
        if evidence and dedup.allow(("port_scan", slow_key), r["ts"]):
            return _mk(r, host, "port_scan_slow", attack="port_scan", score=0.9,
                       summary=f"{mac}가 {evidence['rolling_window_s']:.0f}초 동안 "
                               f"서로 다른 목적지 포트 {evidence['rolling_unique_dst_ports']}개를 탐색",
                       evidence=evidence)

    return None


def _seg_alert(r: dict, dedup: Deduper):
    seg = {"mac": None, "ip": None, "sw": r.get("sw"), "port": r.get("port")}
    discover = int(r.get("dhcp_discover") or 0)
    chaddrs = int(r.get("dhcp_chaddrs") or 0)
    new_macs = int(r.get("new_src_macs") or 0)

    # R5: DHCP 고갈 (가짜 chaddr DISCOVER 폭주) — MAC 플러딩보다 먼저.
    if (r.get("win") == 1
            and (discover >= DHCP_STARVE_DISCOVER
                 or chaddrs >= DHCP_STARVE_CHADDRS)):
        key = ("dhcp_starve", r.get("sw"), r.get("port"))
        if dedup.allow(key, r["ts"]):
            return _mk(r, seg, "dhcp_starve", attack="dhcp_starve", score=1.0,
                       summary=f"구간(sw={r.get('sw')},port={r.get('port')})에서 "
                               f"DHCP DISCOVER {discover}/chaddr {chaddrs} 급증",
                       evidence={"dhcp_discover": discover,
                                 "dhcp_chaddrs": chaddrs,
                                 "new_src_macs": new_macs})
        # DHCP 고갈 신호가 있는데 중복 억제 중이면 여기서 끝낸다. 아래 R3으로 내려가면
        # 같은 공격이 10초 뒤 mac_flood 경보로 한 번 더 나가 오탐이 된다.
        return None

    # R3: MAC 플러딩 (DHCP 고갈 신호가 없을 때만). 5초 창은 저속 공격을 보완한다.
    mac_flood = ((r.get("win") == 1 and new_macs >= MAC_FLOOD_NEW_MACS)
                 # 5초 창에서는 DHCP를 요청한 새 MAC을 뺀다. 빼지 않으면 DHCP 고갈(R5)이
                 # mac_flood 경보로도 나가 공격 종류가 틀린 경보가 된다.
                 or (r.get("win") == 5 and new_macs - chaddrs >= MAC_FLOOD_5S_NEW_MACS))
    if mac_flood:
        key = ("mac_flood", r.get("sw"), r.get("port"))
        if dedup.allow(key, r["ts"]):
            return _mk(r, seg, "mac_flood", attack="mac_flood", score=1.0,
                       summary=f"구간(sw={r.get('sw')},port={r.get('port')})에서 "
                               f"새 MAC {new_macs}개 급증(MAC 플러딩)",
                       evidence={"new_src_macs": new_macs,
                                 "src_macs": r.get("src_macs", 0)})

    return None


_SEQ = [0]


def _mk(feat, attacker, source, *, attack, score, summary, evidence):
    _SEQ[0] += 1
    # 오프라인: 경보 시각 = 근거 특징 창이 끝난 시각
    return make("alert", ts=feat["ts"], alert_id=f"rule-{_SEQ[0]:06d}",
                detector="rule", source=source, attack=attack, score=score,
                attacker=attacker, victim=None, feature_ts=feat["ts"],
                win=feat["win"], summary=summary, evidence=evidence)


def main() -> None:
    p = argparse.ArgumentParser(description="규칙 기반 탐지기 (P4)")
    p.add_argument("run_dir")
    a = p.parse_args()
    detect(Path(a.run_dir))


if __name__ == "__main__":
    main()
