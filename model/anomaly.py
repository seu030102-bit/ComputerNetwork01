#!/usr/bin/env python3
"""처음 보는 공격 알림: 정상 트래픽에서 본 적 없는 크기의 값이 나오면 알린다 (차단하지 않음).

규칙과 AI는 아는 공격만 잡는다. 이 모듈은 공격을 배우지 않고 정상 트래픽의 최댓값만 기억해,
그 범위를 넘으면 notices.jsonl에 "알 수 없는 이상"을 남긴다. 공격에 반응한 피해자도 이상해
보이므로 누가 공격자인지는 단정하지 않는다. 그래서 SDN inbox에 쓰는 기능이 아예 없다.

    # 기준 만들기 (정상 창만 사용: 공격 시작 전, 정상 실험, 정상 기기의 DHCP 접속)
    python3 model/anomaly.py learn data/w13_runs/* data/runs/*-dhcp_join_* --out model/normal_range.json
    # 평가: 실험 폴더에 돌려 표로
    python3 model/anomaly.py eval data/runs/* [--ignore-alerts]
    # 실시간 (capture/live.py와 같이). run_demo.sh --anomaly 가 켜 준다
    python3 model/anomaly.py live --auto

알림 조건
  - 어떤 값이 정상 최댓값 × margin 을 넘고
  - 그 뒤 HOLD초 동안 규칙·AI 경보가 없으며, 최근 QUIET초 안에도 없었다 (이미 설명된 이상은 알리지 않음).
    차단된 공격이 계속되면 경보는 다시 나지 않으므로, 설명된 이상이 QUIET초 안에 이어지는 동안도 설명된 것으로 본다
  - 알림은 REPEAT초에 한 번. 같은 때 보인 이상은 하나로 묶는다
"""
from __future__ import annotations

import argparse
import json
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import read, write  # noqa: E402
from rules.detect import half_open_syn, unsolicited_foreign  # noqa: E402

# 패킷 수(pkts)와 접속한 상대 수(dst_ips)는 뺐다. 실제 사용자는 실험망 정상 기기보다 훨씬 많은 서버와
# 통신해서 알림의 대부분이 이 둘이었고, 실험망 공격 실험에서 알린 수는 둘을 빼도 같았다 (부록 Q)
HOST = ["bytes", "arp_req", "arp_rep", "arp_grat", "arp_rep_unsolicited", "arp_ip_claims",
        "arp_ip_conflicts", "dhcp_offer", "dhcp_ack", "dhcp_discover", "tcp_syn", "tcp_synack_in",
        "tcp_rst_in", "icmp_unreach_in", "dst_ports", "dns_resp"]
# 포트 단위 SYN 수도 뺐다. 연결이 맺어졌는지 모르는 값이라 실제 브라우저에서 울렸고, 호스트 단위의
# '맺지 못한 SYN'이 같은 공격을 본다 (실험망 공격 실험에서 알린 수 그대로, 부록 Q)
SEG = ["src_macs", "new_src_macs", "dhcp_discover", "dhcp_chaddrs", "dhcp_offer", "dhcp_servers",
       "arp_rep"]
NAMES = {
    "pkts": "패킷 수", "bytes": "바이트 수", "arp_req": "ARP 요청", "arp_rep": "ARP 응답",
    "arp_grat": "스스로 알리는 ARP", "arp_rep_unsolicited": "요청 없는 ARP 응답",
    "arp_ip_claims": "주장한 IP 수", "arp_ip_conflicts": "IP 주인 충돌", "dhcp_offer": "DHCP 주소 제안",
    "dhcp_ack": "DHCP 승인", "dhcp_discover": "DHCP 주소 요청", "tcp_syn": "맺지 못한 TCP 연결 시도",
    "tcp_synack_in": "이어지지 않은 연결 응답", "tcp_rst_in": "받은 연결 거절", "icmp_unreach_in": "받은 도달 불가 응답",
    "dst_ips": "접속한 상대 수", "dst_ports": "연결을 시도한 포트 수", "dns_resp": "DNS 응답",
    "src_macs": "포트의 MAC 수", "new_src_macs": "포트의 새 MAC 수", "dhcp_chaddrs": "DHCP를 요청한 기기 수",
    "dhcp_servers": "DHCP 서버 수"}
MARGIN = 1.5      # 검증 실험에서 평상시 알림이 0이 되는 가장 작은 값 (1.0, 1.2, 1.5, 2.0 중)
ALERTS = ("alerts_rule.jsonl", "alerts_ai.jsonl", "alerts_llm.jsonl")
HOLD, QUIET, REPEAT = 3.0, 30.0, 30.0
RANGE = ROOT / "model" / "normal_range.json"


def fields(rec: dict) -> list[str]:
    return {"feat_host": HOST, "feat_seg": SEG}.get(rec.get("type"), [])


def key_of(rec: dict) -> str:
    return f"{rec['type']}:{rec['win']}"


def value(rec: dict, k: str) -> float:
    """알림에 쓰는 값. 호스트 창에서는 공격과 직접 관련된 쪽으로 좁힌다 (옛 기록은 원래 값):
    tcp_syn·tcp_synack_in → 연결로 이어지지 않은 것, arp_rep_unsolicited → 자기 주소가 아닌 것, dst_ports → SYN을 보낸 포트."""
    if rec.get("type") == "feat_host":
        if k == "tcp_syn":
            return half_open_syn(rec)
        if k == "tcp_synack_in":     # 받은 SYN-ACK 중 연결로 이어지지 않은 것 (스캔하면 RST로 끊는다)
            return max(0, int(rec.get(k) or 0) - int(rec.get("tcp_handshakes") or 0))
        if k == "arp_rep_unsolicited":
            return unsolicited_foreign(rec)
        if k == "dst_ports" and "dst_port_values" in rec:
            return len(rec["dst_port_values"])
    return rec.get(k) or 0


def features(run: Path) -> list[dict]:
    recs = []
    for w in (1, 5):
        f = run / f"features_{w}s.jsonl"
        if f.exists():
            recs += [r for r in read(f) if fields(r)]
    return sorted(recs, key=lambda r: r["ts"])


def jl(p: Path) -> list[dict]:
    return list(read(p)) if p.exists() else []


def learn(runs: list[Path]) -> dict:
    """정상 창에서 본 최댓값. 공격이 있는 실험은 공격 시작 전 창만 쓴다."""
    top: dict[str, dict[str, float]] = {}
    windows = 0
    for d in runs:
        start = min((x["start_ts"] for x in jl(d / "labels.jsonl")), default=float("inf"))
        for r in features(d):
            if r["ts"] < start:
                windows += 1
                t = top.setdefault(key_of(r), {})
                for k in fields(r):
                    t[k] = max(t.get(k, 0), value(r, k))
    return {"max": top, "windows": windows, "runs": len(runs)}


class RangeDetector:
    def __init__(self, base: dict, margin: float = MARGIN):
        self.max, self.margin = base["max"], margin

    def over(self, rec: dict) -> list[dict]:
        """정상 범위를 넘은 특징. 많이 넘은 순서."""
        top = self.max.get(key_of(rec)) if fields(rec) else None
        if top is None:
            return []
        hit = [{"feature": k, "value": value(rec, k), "normal_max": top.get(k, 0)}
               for k in fields(rec) if value(rec, k) > top.get(k, 0) * self.margin]
        return sorted(hit, key=lambda h: -h["value"] / (h["normal_max"] or 0.1))


def place(rec: dict) -> dict:
    h = rec.get("host") or {}
    return ({"mac": h.get("mac"), "ip": h.get("ip"), "sw": h.get("sw"), "port": h.get("port")}
            if rec["type"] == "feat_host" else {"mac": None, "ip": None, "sw": rec.get("sw"), "port": rec.get("port")})


def notice(found: list[tuple[dict, list[dict]]], ts: float) -> dict:
    """같은 때 보인 이상들을 알림 하나로. 가장 크게 벗어난 것을 앞에 쓴다."""
    ratio = lambda o: o["value"] / (o["normal_max"] or 0.1)      # noqa: E731
    found = sorted(found, key=lambda f: -ratio(f[1][0]))
    rec, over = found[0]
    w = place(rec)
    where = w["ip"] or w["mac"] or (f"{w['sw']} 포트 {w['port']}" if w["port"] is not None else "망 전체")
    o = over[0]
    return {"v": 1, "type": "notice", "ts": ts, "feature_ts": min(r["ts"] for r, _ in found), "win": rec["win"],
            "where": w, "over": over[:4], "others": [place(r) for r, _ in found[1:6]],
            "summary": f"알 수 없는 이상: {where}의 {NAMES[o['feature']]} {o['value']:g} (정상 최대 {o['normal_max']:g})"}


class Notifier:
    """이상 창을 HOLD초 보류했다가, 그 사이 규칙·AI 경보가 없으면 알림으로 낸다."""

    def __init__(self, det: RangeDetector, hold: float = HOLD):
        self.det, self.hold = det, hold
        self.wait: list[tuple[float, dict, list[dict]]] = []
        self.alert_ts: float = float("-inf")
        self.last = float("-inf")

    def alert(self, ts: float) -> None:
        self.alert_ts = max(self.alert_ts, ts)

    def feed(self, rec: dict, now: float) -> None:
        over = self.det.over(rec)
        if over:
            self.wait.append((now, rec, over))

    def due(self, now: float) -> list[dict]:
        found, keep, first = [], [], now
        for t, rec, over in self.wait:
            if now < t + self.hold:
                keep.append((t, rec, over))
                continue
            if self.alert_ts >= t - QUIET:
                self.alert_ts = max(self.alert_ts, t)      # 이미 경보가 설명한 이상이 이어지는 중
                continue
            if self.last <= t - REPEAT:
                found.append((rec, over))
                first = min(first, t)
        self.wait = keep
        if not found:
            return []
        self.last = first
        return [notice(found, now)]


def replay(run: Path, det: RangeDetector, ignore_alerts: bool = False) -> list[dict]:
    """끝난 실험을 시각순으로 다시 흘려 본다. ignore_alerts면 규칙·AI가 없다고 치고 센다."""
    n = Notifier(det, 0.0 if ignore_alerts else HOLD)
    alerts = [] if ignore_alerts else sorted(
        a["ts"] for f in ALERTS for a in jl(run / f))
    out: list[dict] = []
    recs = features(run)
    for r in recs:
        while alerts and alerts[0] <= r["ts"]:
            n.alert(alerts.pop(0))
        n.feed(r, r["ts"])
        out += n.due(r["ts"])
    if recs:
        for t in alerts:
            n.alert(t)
        out += n.due(recs[-1]["ts"] + HOLD)
    return out


def evaluate(runs: list[Path], det: RangeDetector, ignore_alerts: bool) -> str:
    by: dict[str, dict] = {}
    quiet = quiet_sec = 0.0
    for d in runs:
        recs = features(d)
        if not recs:
            continue
        name = json.loads((d / "meta.json").read_text(encoding="utf-8"))["scenario"] if (d / "meta.json").exists() \
            else d.name.split("-", 2)[-1]
        labels = jl(d / "labels.jsonl")
        start = min((x["start_ts"] for x in labels), default=float("inf"))
        # 공격 뒤에는 피해자의 반응이 남으므로 평상시로 치지 않는다
        got = replay(d, det, ignore_alerts)
        q = [x for x in got if x["feature_ts"] < start]
        a = [x for x in got if x["feature_ts"] >= start]
        quiet += len(q)
        quiet_sec += min(start, recs[-1]["ts"]) - recs[0]["ts"]
        s = by.setdefault(name, {"n": 0, "hit": 0, "quiet": 0, "delay": [], "attack": bool(labels)})
        s["n"] += 1
        s["hit"] += bool(a)
        s["quiet"] += len(q)
        if a:
            s["delay"].append(a[0]["feature_ts"] - start)
    out = ["| 시나리오 | 실험 | 이상을 알린 실험 | 첫 이상까지 중앙값(s) | 평상시 알림 |", "|---|---:|---:|---:|---:|"]
    for k, s in sorted(by.items(), key=lambda x: (not x[1]["attack"], x[0])):
        dl = sorted(s["delay"])
        out.append(f"| {k} | {s['n']} | {s['hit'] if s['attack'] else '—'} | "
                   f"{f'{dl[len(dl) // 2]:.1f}' if dl else '—'} | {s['quiet']} |")
    atk = [s for s in by.values() if s["attack"]]
    out.append(f"| **합계** | {sum(s['n'] for s in by.values())} | {sum(s['hit'] for s in atk)}/{sum(s['n'] for s in atk)} "
               f"| | {quiet:.0f} (평상시 {quiet_sec / 60:.0f}분) |")
    return "\n".join(out)


def live(a) -> int:
    """특징과 경보 파일을 따라 읽는다. 파일이 아직 없어도 기다린다."""
    from model.live_infer import give_back_to_user, wait_run_dir
    stopped = False

    def on_sig(*_):
        nonlocal stopped
        stopped = True
    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, on_sig)
    run = Path(a.run_dir) if a.run_dir else wait_run_dir(Path(a.runs_dir), time.time(), lambda: stopped)
    if run is None:
        return 1
    n = Notifier(RangeDetector(json.loads(Path(a.range).read_text(encoding="utf-8")), a.margin))
    pos: dict[str, int] = {}
    iface, seen, gone_at, count = Path(f"/sys/class/net/{a.iface}"), False, None, 0
    print(f"[이상 알림] 시작: {run}", flush=True)

    def new_lines(name: str) -> list[dict]:
        f = run / name
        if not f.exists():
            return []
        with open(f, "rb") as fh:
            fh.seek(pos.get(name, 0))
            buf = fh.read()
        end = buf.rfind(b"\n") + 1                         # 쓰는 중인 마지막 줄은 다음에 읽는다
        pos[name] = pos.get(name, 0) + end
        return [json.loads(x) for x in buf[:end].splitlines() if x.strip()]

    with open(run / "notices.jsonl", "a", encoding="utf-8") as out:
        while not stopped:
            now = time.time()
            for f in ALERTS:
                for r in new_lines(f):
                    n.alert(r["ts"])
            for f in ("features_1s.jsonl", "features_5s.jsonl"):
                for r in new_lines(f):
                    n.feed(r, now)
            for x in n.due(now):
                count += 1
                write(out, x)
                out.flush()
                print(f"[이상 알림] {x['summary']}", flush=True)
            up = iface.exists()
            seen |= up
            if seen and not up:                            # 실험 끝: 보류 중인 것까지 보고 끝낸다
                gone_at = gone_at or now
                if now > gone_at + HOLD + 1:
                    break
            time.sleep(0.2)
    give_back_to_user([run / "notices.jsonl"])
    print(f"[이상 알림] 끝: 알림 {count}개", flush=True)
    return 0


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="처음 보는 공격 알림 (정상 범위 초과, 차단 없음)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("learn")
    s.add_argument("runs", nargs="+", type=Path)
    s.add_argument("--out", type=Path, default=RANGE)
    s = sub.add_parser("eval")
    s.add_argument("runs", nargs="+", type=Path)
    s.add_argument("--range", type=Path, default=RANGE)
    s.add_argument("--margin", type=float, default=MARGIN)
    s.add_argument("--ignore-alerts", action="store_true", help="규칙·AI 경보가 없다고 치고 센다 (처음 보는 공격 가정)")
    s = sub.add_parser("live")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--auto", action="store_true")
    g.add_argument("--run-dir")
    s.add_argument("--runs-dir", default=str(ROOT / "data" / "runs"))
    s.add_argument("--range", default=str(RANGE))
    s.add_argument("--margin", type=float, default=MARGIN)
    s.add_argument("--iface", default="mon0")
    a = p.parse_args()
    if a.cmd == "learn":
        base = learn(a.runs)
        a.out.write_text(json.dumps(base, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        print(f"정상 창 {base['windows']}개, 실험 {base['runs']}개 → {a.out}")
        return 0
    if a.cmd == "eval":
        base = json.loads(a.range.read_text(encoding="utf-8"))
        print(evaluate(a.runs, RangeDetector(base, a.margin), a.ignore_alerts))
        return 0
    return live(a)


if __name__ == "__main__":
    sys.exit(main())
