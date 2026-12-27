#!/usr/bin/env python3
"""실제 정상 트래픽 재생 시험: 공개된 실제 사용자 pcap을 실험망 주소로 바꿔 탐지기에 흘린다.

실제 사용자 PC 한 대와 공유기 사이의 패킷만 담긴 캡처(예: Stratosphere CTU-Normal)를 쓴다.
탐지기는 실험망의 호스트 표(env/hosts.py)를 알고 있으므로, 실제 주소를 실험망 주소로 바꿔야
"등록된 PC가 평소처럼 쓰는 트래픽"이 된다. 바꾸는 것은 주소뿐이고 패킷 내용과 시각은 그대로다.

  - 사용자 PC의 MAC·IP          → 실험망 클라이언트(기본 h1)의 MAC·IP
  - 공유기의 MAC·IP              → 실험망 게이트웨이(gw)의 MAC·IP
  - 공유기가 보낸 DHCP 응답(UDP 67) → 실험망 DHCP 서버(dhcp)의 MAC·IP
    (가정용 공유기는 게이트웨이와 DHCP 서버를 겸한다. 실험망은 둘이 따로라 등록된 서버로 옮긴다)
  - ARP 본문의 주소도 같은 표로 바꾸고, IP·TCP·UDP 체크섬은 다시 맞춘다
  - 인터넷 쪽 주소는 그대로 둔다 (공유기 너머이므로 이더넷으로는 공유기 MAC에서 온다)

    python3 eval/real_replay.py prepare in.pcap out.pcap --host-ip 10.0.0.46 --gw-ip 10.0.0.1 [--as h1]
    python3 eval/real_replay.py merge out.pcap a.pcap b.pcap      # 사용자 여럿을 같은 시각에 시작하게 합침
    sudo python3 eval/real_replay.py send out.pcap --iface rp0 --seconds 600   # 원래 속도로 실시간 재생
"""
from __future__ import annotations

import argparse
import heapq
import socket
import struct
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.pcapio import read_pcap, write_header, write_packet  # noqa: E402


def mac_b(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


def ip_b(ip: str) -> bytes:
    return socket.inet_aton(ip)


def _csum_fix(csum: int, old: bytes, new: bytes) -> int:
    """RFC 1624: 16비트 단어 old가 new로 바뀔 때 체크섬을 다시 계산하지 않고 고친다."""
    c = ~csum & 0xFFFF
    for i in range(0, len(old), 2):
        c += (~int.from_bytes(old[i:i + 2], "big") & 0xFFFF) + int.from_bytes(new[i:i + 2], "big")
    while c >> 16:
        c = (c & 0xFFFF) + (c >> 16)
    return ~c & 0xFFFF


def _ip_csum(hdr: bytes) -> int:
    s = sum(struct.unpack(f"!{len(hdr) // 2}H", hdr))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Rewriter:
    def __init__(self, mac_map: dict[bytes, bytes], ip_map: dict[bytes, bytes],
                 router_mac: bytes, dhcp_mac: bytes, dhcp_ip: bytes):
        """router_mac: 원래 캡처의 공유기 MAC. 이 MAC이 보낸 DHCP 응답을 실험망 DHCP 서버로 옮긴다."""
        self.mac_map, self.ip_map = mac_map, ip_map
        self.router_mac, self.dhcp_mac, self.dhcp_ip = router_mac, dhcp_mac, dhcp_ip
        self.count: Counter = Counter()

    def _m(self, b: bytes) -> bytes:
        return self.mac_map.get(b, b)

    def _i(self, b: bytes) -> bytes:
        return self.ip_map.get(b, b)

    def rewrite(self, data: bytes) -> bytes:
        if len(data) < 14:
            return data
        p = bytearray(data)
        dst, src = bytes(p[0:6]), bytes(p[6:12])
        p[0:6], p[6:12] = self._m(dst), self._m(src)
        off, etype = 14, int.from_bytes(p[12:14], "big")
        if etype == 0x8100 and len(p) >= 18:          # VLAN 태그 하나
            off, etype = 18, int.from_bytes(p[16:18], "big")
        if etype == 0x0806 and len(p) >= off + 28:     # ARP 본문
            a = off + 8
            p[a:a + 6] = self._m(bytes(p[a:a + 6]))
            p[a + 6:a + 10] = self._i(bytes(p[a + 6:a + 10]))
            p[a + 10:a + 16] = self._m(bytes(p[a + 10:a + 16]))
            p[a + 16:a + 20] = self._i(bytes(p[a + 16:a + 20]))
            self.count["arp"] += 1
        elif etype == 0x0800 and len(p) >= off + 20:
            ihl = (p[off] & 0x0F) * 4
            proto = p[off + 9]
            old_src, old_dst = bytes(p[off + 12:off + 16]), bytes(p[off + 16:off + 20])
            new_src, new_dst = self._i(old_src), self._i(old_dst)
            l4 = off + ihl
            sport = int.from_bytes(p[l4:l4 + 2], "big") if len(p) >= l4 + 4 else 0
            if proto == 17 and sport == 67 and src == self.router_mac:   # 공유기의 DHCP 응답
                p[6:12] = self.dhcp_mac
                new_src = self.dhcp_ip
                self.count["dhcp_from_router"] += 1
            p[off + 12:off + 16], p[off + 16:off + 20] = new_src, new_dst
            p[off + 10:off + 12] = b"\0\0"
            p[off + 10:off + 12] = _ip_csum(bytes(p[off:off + ihl])).to_bytes(2, "big")
            old, new = old_src + old_dst, new_src + new_dst
            frag = int.from_bytes(p[off + 6:off + 8], "big") & 0x1FFF
            if old != new and frag == 0:
                c = l4 + (16 if proto == 6 else 6)      # TCP·UDP 체크섬 위치
                if proto in (6, 17) and len(p) >= c + 2:
                    cs = int.from_bytes(p[c:c + 2], "big")
                    if not (proto == 17 and cs == 0):   # UDP 0 = 체크섬 없음
                        p[c:c + 2] = _csum_fix(cs, old, new).to_bytes(2, "big")
            self.count["ipv4"] += 1
        else:
            self.count[f"other_0x{etype:04x}"] += 1
        return bytes(p)


def _endpoints(pcap: Path, host_ip: bytes, gw_ip: bytes) -> tuple[bytes, bytes, Counter]:
    """IP 주소로 사용자 PC와 공유기의 MAC을 찾는다. 그 밖의 LAN MAC도 센다."""
    seen: dict[bytes, Counter] = {host_ip: Counter(), gw_ip: Counter()}
    macs: Counter = Counter()
    via: Counter = Counter()        # 다른 망(인터넷)의 IP에서 이 PC로 온 패킷을 전달한 MAC = 공유기
    for _ts, d in read_pcap(pcap):
        if len(d) < 34:
            continue
        macs[d[6:12]] += 1
        etype = d[12:14]
        if etype == b"\x08\x00":
            sip = d[26:30]
            if d[30:34] == host_ip and sip[:3] != host_ip[:3]:
                via[d[6:12]] += 1
        elif etype == b"\x08\x06":
            sip = d[28:32]
        else:
            continue
        if sip in seen:
            seen[sip][d[6:12]] += 1
    if not seen[host_ip]:
        sys.exit("사용자 PC IP가 보낸 패킷이 없습니다. --host-ip를 확인하세요")
    host_mac = seen[host_ip].most_common(1)[0][0]
    if seen[gw_ip]:
        return host_mac, seen[gw_ip].most_common(1)[0][0], macs
    # 공유기가 자기 IP로 보낸 패킷이 없으면(ARP를 빼고 공개한 캡처 등) 인터넷에서 온 패킷을 전달한 MAC.
    # 그것도 없으면 사용자 PC 다음으로 많이 보낸 MAC
    if via:
        return host_mac, via.most_common(1)[0][0], macs
    rest = [(c, m) for m, c in macs.items() if m != host_mac and not m[0] & 1]
    if not rest:
        sys.exit("공유기 MAC을 찾지 못했습니다")
    return host_mac, max(rest)[1], macs


def prepare(src: Path, out: Path, host_ip: str, gw_ip: str, as_host: str, start: float | None = None) -> dict:
    """start: 첫 패킷 시각을 이 epoch 초로 옮긴다(시각을 0부터 다시 매겨 공개한 캡처용). None이면 그대로."""
    from env.hosts import by_name, one
    host_mac, gw_mac, macs = _endpoints(src, ip_b(host_ip), ip_b(gw_ip))
    lab, gw, dh = by_name(as_host), one("gateway"), one("dhcp_server")
    rw = Rewriter({host_mac: mac_b(lab.mac), gw_mac: mac_b(gw.mac)},
                  {ip_b(host_ip): ip_b(lab.ip), ip_b(gw_ip): ip_b(gw.ip)},
                  gw_mac, mac_b(dh.mac), ip_b(dh.ip))
    from capture.fastparse import parse
    n, first, last = 0, None, None
    shift = None
    lan_dns: dict[str, int] = {}
    with open(out, "wb") as fh:
        write_header(fh)
        for ts, d in read_pcap(src):
            if shift is None:
                shift = (start - ts) if start is not None else 0.0
            p = parse(ts, d)
            # 공유기가 아닌 LAN 기기가 이 PC에 DNS 응답을 보냈으면 그 망의 DNS 서버다 (운영자가 등록할 대상)
            if p is not None and p.dns_qr == 1 and p.udp_sport == 53 and p.ip_dst == host_ip and d[6:12] != gw_mac:
                lan_dns[p.smac] = lan_dns.get(p.smac, 0) + 1
            ts += shift
            write_packet(fh, ts, rw.rewrite(d))
            n += 1
            first = ts if first is None else first
            last = ts
    others = {m.hex(":"): c for m, c in macs.items() if m not in (host_mac, gw_mac) and not m[0] & 1}
    return {"packets": n, "seconds": round((last or 0) - (first or 0), 1), "host_mac": host_mac.hex(":"),
            "gw_mac": gw_mac.hex(":"), "as": as_host, "other_lan_macs": others, "counts": dict(rw.count),
            "lan_dns_macs": lan_dns}


def merge(out: Path, srcs: list[Path], start: float | None = None) -> int:
    """여러 pcap을 같은 시각에 시작하도록 맞춰 시간순으로 합친다. 시작 시각 기본값은 첫 파일의 첫 패킷."""
    if start is None:
        start = next(read_pcap(srcs[0]), (0.0, b""))[0]

    def shifted(p: Path):
        it = read_pcap(p)
        first = next(it, None)
        if first is None:
            return
        base = first[0]
        yield start, first[1]
        for ts, d in it:
            yield start + ts - base, d
    n = 0
    with open(out, "wb") as fh:
        write_header(fh)
        for ts, d in heapq.merge(*(shifted(p) for p in srcs), key=lambda x: x[0]):
            write_packet(fh, ts, d)
            n += 1
    return n


def send(pcap: Path, iface: str, seconds: float, skip: float = 0.0) -> int:
    """원래 시간 간격대로 iface에 보낸다(리눅스, root). skip초 뒤부터 seconds초 동안."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    t0 = base = None
    n = 0
    for ts, d in read_pcap(pcap):
        if base is None:
            base = ts + skip
        if ts < base:
            continue
        if ts - base > seconds:
            break
        if t0 is None:
            t0 = time.monotonic()
        wait = (ts - base) - (time.monotonic() - t0)
        if wait > 0:
            time.sleep(wait)
        try:
            s.send(d[:9000])
        except OSError:
            pass
        n += 1
    return n


def offline(pcap: Path, name: str, runs_dir: Path, ai_python: str, model: str, thresholds: str,
            note: str = "", dns_servers: list[str] | None = None) -> dict:
    """주소를 바꾼 pcap을 실험 폴더로 만들고, 실험 때와 같은 특징 추출·규칙·AI·이상 알림·SDN 기록을 돌린다."""
    import json
    import os
    import subprocess
    from datetime import datetime

    from env.hosts import HOSTS, SWITCH
    first = last = None
    for ts, _d in read_pcap(pcap):
        first = ts if first is None else first
        last = ts
    run = runs_dir / f"{datetime.now():%Y%m%d-%H%M%S}-real_{name}"
    run.mkdir(parents=True)
    try:
        os.symlink(pcap.resolve(), run / "capture.pcap")
    except OSError:
        import shutil
        shutil.copy(pcap, run / "capture.pcap")
    meta = {"v": 1, "run_id": run.name, "scenario": f"real_{name}", "start_ts": first, "end_ts": last,
            "topology": f"single switch {SWITCH}, {len(HOSTS)} hosts",
            "hosts": [{"name": h.name, "role": h.role, "mac": h.mac, "ip": h.ip, "sw": h.sw, "port": h.port}
                      for h in HOSTS],
            "dhcp_servers": [h.mac for h in HOSTS if h.role == "dhcp_server"],
            "notes": f"attack=normal, real_replay={note or pcap.name}"}
    if dns_servers:
        # 캡처한 망에서 게이트웨이 말고도 DNS에 답하는 기기(prepare의 lan_dns_macs). 운영자가 등록하는 설정
        meta["dns_servers"] = [m.lower() for m in dns_servers]
    (run / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    steps = [[sys.executable, "capture/extract.py", str(run)],
             [sys.executable, "rules/detect.py", str(run)],
             [ai_python, "model/live_infer.py", "--replay", "--run-dir", str(run), "--model", model,
              "--thresholds", thresholds],
             [sys.executable, "sdn/apply_alerts.py", str(run), "--offline"]]
    for cmd in steps:
        r = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"실패: {' '.join(cmd)}\n{r.stderr[-2000:]}")
    return summarize(run)


def summarize(run: Path) -> dict:
    """실험 폴더 하나의 오탐 요약: 경보(규칙·AI), 이상 알림, 막았을 대상, 트래픽 양."""
    import json
    import statistics as st

    from model.anomaly import RANGE, RangeDetector, replay

    def jl(f: str) -> list[dict]:
        q = run / f
        return [json.loads(x) for x in q.read_text(encoding="utf-8").splitlines() if x.strip()] if q.exists() else []
    feats = [r for r in jl("features_1s.jsonl") if r.get("type") == "feat_host"]
    by_win: dict[float, list[dict]] = {}
    for r in feats:
        by_win.setdefault(r["ts"], []).append(r)
    pkts = [sum(r.get("pkts", 0) for r in v) for v in by_win.values()] or [0]
    det = RangeDetector(json.loads(RANGE.read_text(encoding="utf-8")))
    meta = json.loads((run / "meta.json").read_text(encoding="utf-8"))
    rule, ai = jl("alerts_rule.jsonl"), jl("alerts_ai.jsonl")
    blocks = [a for a in jl("actions.jsonl") if a.get("action") in ("block", "pre_drop")]
    return {"run": run.name, "minutes": round((meta["end_ts"] - meta["start_ts"]) / 60, 1),
            "windows_1s": len(by_win), "pps_median": st.median(pkts), "pps_max": max(pkts),
            "max_dst_ips_1s": max((r.get("dst_ips", 0) for r in feats), default=0),
            "max_dst_ports_1s": max((r.get("dst_ports", 0) for r in feats), default=0),
            "max_tcp_syn_1s": max((r.get("tcp_syn", 0) for r in feats), default=0),
            "rule_alerts": dict(Counter(a["attack"] for a in rule)),
            "ai_alerts": dict(Counter(a["attack"] for a in ai)),
            "anomaly_notices": len(replay(run, det, ignore_alerts=True)),
            "would_block": len(blocks)}


def relearn(base: Path, learn_runs: list[Path], eval_runs: list[Path],
            attack_runs: list[Path] | None = None) -> list[dict]:
    """이상 알림의 정상 범위에 현장 트래픽(learn_runs)을 더해 배운 뒤, 다른 실험(eval_runs)의 알림 수와
    실험망 공격(attack_runs)을 알린 실험 수를 전후로 센다."""
    import json

    from model.anomaly import RangeDetector, learn, replay
    old = json.loads(base.read_text(encoding="utf-8"))
    add = learn(learn_runs)
    merged = {k: dict(v) for k, v in old["max"].items()}
    for k, v in add["max"].items():
        t = merged.setdefault(k, {})
        for f, x in v.items():
            t[f] = max(t.get(f, 0), x)
    before, after = RangeDetector(old), RangeDetector({"max": merged})
    out = [{"run": r.name, "before": len(replay(r, before, ignore_alerts=True)),
            "after": len(replay(r, after, ignore_alerts=True))} for r in eval_runs]
    # 실험망 공격: 공격 시작 뒤 알림이 한 번이라도 난 실험 수 (시나리오별)
    per: dict[str, dict[str, int]] = {}
    for r in attack_runs or []:
        lab = r / "labels.jsonl"
        if "real_" in r.name or not (r / "meta.json").exists() or not lab.exists():
            continue
        labels = [json.loads(x) for x in lab.read_text(encoding="utf-8").splitlines() if x.strip()]
        if not labels or not (r / "features_1s.jsonl").exists():
            continue
        start = min(x["start_ts"] for x in labels)
        sc = json.loads((r / "meta.json").read_text(encoding="utf-8"))["scenario"]
        c = per.setdefault(sc, {"runs": 0, "before": 0, "after": 0})
        c["runs"] += 1
        for k, det in (("before", before), ("after", after)):
            c[k] += any(n["feature_ts"] >= start for n in replay(r, det, ignore_alerts=True))
    for sc, c in sorted(per.items()):
        out.append({"attack_scenario": sc, **c})
    return out


def main() -> None:
    p = argparse.ArgumentParser(description="실제 정상 트래픽 재생")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("prepare")
    s.add_argument("src", type=Path)
    s.add_argument("out", type=Path)
    s.add_argument("--host-ip", required=True)
    s.add_argument("--gw-ip", required=True, help="공유기 IP (캡처에 이 IP가 안 보이면 MAC으로 찾음)")
    s.add_argument("--as", dest="as_host", default="h1")
    s.add_argument("--start", type=float, default=None,
                   help="첫 패킷 시각(epoch 초). 시각이 0부터 시작하는 캡처는 원래 날짜로 옮긴다")
    s = sub.add_parser("merge")
    s.add_argument("out", type=Path)
    s.add_argument("srcs", type=Path, nargs="+")
    s.add_argument("--start", type=float, default=None, help="합친 pcap의 첫 시각 (기본: 첫 파일의 첫 패킷)")
    s = sub.add_parser("send")
    s.add_argument("pcap", type=Path)
    s.add_argument("--iface", required=True)
    s.add_argument("--seconds", type=float, default=600)
    s.add_argument("--skip", type=float, default=0.0)
    s = sub.add_parser("offline")
    s.add_argument("pcap", type=Path)
    s.add_argument("--name", required=True)
    s.add_argument("--note", default="")
    s.add_argument("--runs-dir", type=Path, default=ROOT / "data" / "runs")
    s.add_argument("--ai-python", default=str(ROOT / ".venv-model" / "bin" / "python"))
    s.add_argument("--model", default="model/rf_w15_ctx.joblib")
    s.add_argument("--thresholds", default="model/thresholds_w15.json")
    s.add_argument("--dns-server", action="append", default=[],
                   help="게이트웨이 말고 정상 DNS 서버로 등록할 MAC (prepare의 lan_dns_macs)")
    s = sub.add_parser("relearn")
    s.add_argument("--base", type=Path, default=ROOT / "model" / "normal_range.json")
    s.add_argument("--learn", type=Path, nargs="+", required=True)
    s.add_argument("--eval", type=Path, nargs="+", required=True)
    s.add_argument("--attacks", type=Path, nargs="*", default=[], help="실험망 공격 실험 (예: data/runs/*)")
    s = sub.add_parser("summary")
    s.add_argument("runs", type=Path, nargs="+")
    a = p.parse_args()
    if a.cmd == "offline":
        import json
        print(json.dumps(offline(a.pcap, a.name, a.runs_dir, a.ai_python, a.model, a.thresholds, a.note,
                                 a.dns_server),
                         ensure_ascii=False))
        return
    if a.cmd == "relearn":
        import json
        for x in relearn(a.base, a.learn, a.eval, a.attacks):
            print(json.dumps(x, ensure_ascii=False))
        return
    if a.cmd == "summary":
        import json
        for r in a.runs:
            print(json.dumps(summarize(r), ensure_ascii=False))
        return
    if a.cmd == "prepare":
        import json
        print(json.dumps(prepare(a.src, a.out, a.host_ip, a.gw_ip, a.as_host, a.start), ensure_ascii=False))
    elif a.cmd == "merge":
        print(f"{merge(a.out, a.srcs, a.start)}개 패킷 → {a.out}")
    else:
        print(f"{send(a.pcap, a.iface, a.seconds, a.skip)}개 보냄")


if __name__ == "__main__":
    main()
