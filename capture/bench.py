"""캡처 처리 속도 측정 (P2, 13주차).

두 가지를 잽니다.

1) offline — 파이썬 처리 단계별 속도 (root 불필요)
       python3 capture/bench.py offline                      # 기본: 정상 1개 + mac_flood 1개
       python3 capture/bench.py offline data/runs/<run_id> ...
   pcap 읽기만 / scapy 해석만(12주차까지 방식의 상한) / 새 파서 + 특징 집계 각각 초당 패킷 수,
   그리고 실험망에서 실제로 나온 최대 초당 패킷 수(features_1s 기준)를 같이 보여 줍니다.

2) live — 실제 live.py 경로(소켓 → scapy → 특징 → 규칙 판정)에 속도를 올려 가며 패킷을 흘림 (root)
       sudo PYTHONPATH=$PWD python3 capture/bench.py live
       sudo PYTHONPATH=$PWD python3 capture/bench.py live --rates 2000,5000,10000 --secs 8 --clip
   veth 쌍(bench0 ↔ bench1)을 만들고 tcpreplay로 bench0에 보내면 live.py의 LiveCapture가
   bench1에서 받습니다. 속도마다: 보낸 수, 커널 버퍼 drop, 처리한 수, 보내기가 끝난 뒤
   밀린 패킷을 다 처리하기까지 걸린 시간(밀림), 특징 기록 지연을 표로 출력합니다.
   "견딤" = drop 0 이고 밀림 1초 미만.

필요: tcpreplay (sudo apt install tcpreplay)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.pcapio import read_pcap, write_pcap  # noqa: E402

RUNS = ROOT / "data" / "runs"


def default_runs() -> list[Path]:
    out = []
    for kind in ("normal", "mac_flood"):
        c = sorted(RUNS.glob(f"*-{kind}"))
        if c:
            out.append(c[0])
    return out


def lab_peak_pps() -> tuple[int, str]:
    """features_1s의 feat_seg pkts를 창마다 더해 실험망 최대 초당 패킷 수."""
    best, where = 0, ""
    for f in RUNS.glob("*/features_1s.jsonl"):
        per = {}
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                if r["type"] == "feat_seg":
                    per[r["ts"]] = per.get(r["ts"], 0) + r["pkts"]
        if per and max(per.values()) > best:
            best, where = max(per.values()), f.parent.name
    return best, where


# ------------------------------------------------------------------ offline

def bench_offline(runs: list[Path], limit: int) -> None:
    from scapy.all import Ether

    from capture.extract import load_meta
    from capture.features import FeatureAggregator, legit_dhcp_from_meta

    print("| 실험 | 패킷 | 읽기만 (pps) | scapy 해석만 = 예전 방식 상한 (pps) "
          "| 새 파서 + 특징 (pps) | 배 |")
    print("|---|---|---|---|---|---|")
    for run in runs:
        pkts = []
        t = time.perf_counter()
        for ts, data in read_pcap(run / "capture.pcap"):
            pkts.append((ts, data))
            if len(pkts) >= limit:
                break
        r_read = len(pkts) / (time.perf_counter() - t)

        t = time.perf_counter()
        for ts, data in pkts:
            Ether(data)
        r_scapy = len(pkts) / (time.perf_counter() - t)

        meta, mac2port, mac2ip = load_meta(run)
        agg = FeatureAggregator(mac2port, mac2ip, legit_dhcp=legit_dhcp_from_meta(meta))
        t = time.perf_counter()
        for ts, data in pkts:
            agg.add_raw(ts, data)
        agg.flush(None)
        r_new = len(pkts) / (time.perf_counter() - t)
        print(f"| {run.name} | {len(pkts):,} | {r_read:,.0f} | {r_scapy:,.0f} | {r_new:,.0f} "
              f"| ×{r_new / r_scapy:.0f} |")
    peak, where = lab_peak_pps()
    print(f"\n실험망 최대 초당 패킷 (1초 창 feat_seg pkts 합): {peak:,} ({where})")


# ------------------------------------------------------------------ live

def sh(cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True)


def make_veth() -> None:
    sh("ip link del bench0", check=False)
    sh("ip link add bench0 type veth peer name bench1")
    for i in ("bench0", "bench1"):
        sh(f"sysctl -qw net.ipv6.conf.{i}.disable_ipv6=1", check=False)
        sh(f"ip link set {i} up")


def sample_pcap(run: Path, out: Path, n: int) -> int:
    """실험 pcap 앞부분 n개를 시각만 남긴 채 복사 (tcpreplay --pps가 시각은 무시)."""
    pk = []
    for ts, data in read_pcap(run / "capture.pcap"):
        if len(data) > 1514:            # veth MTU 넘는 GRO 합본 패킷은 tcpreplay가 못 보냄
            continue
        pk.append((ts, data))
        if len(pk) >= n:
            break
    return write_pcap(out, pk)


def live_once(pcap: Path, rate: int, secs: float, clip: bool, tmp: Path) -> dict:
    from capture.clip import AlertClipper
    from capture.live import LiveCapture, RuleBridge

    run_dir = tmp / f"{pcap.stem}-{rate}{'-clip' if clip else ''}"
    run_dir.mkdir()
    clipper = AlertClipper(run_dir) if clip else None
    bridge = RuleBridge(run_dir, None, None, clipper)
    cap = LiveCapture("bench1", run_dir, 0.3, bridge, clipper)
    stop = threading.Event()
    th = threading.Thread(target=cap.run, args=(stop, False), daemon=True)
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        th.start()
        time.sleep(1.0)
        total = int(rate * secs)
        t0 = time.time()
        res = sh(f"tcpreplay -q -i bench0 --pps={rate} --loop=0 --limit={total} {pcap}",
                 check=False)
        t_send = time.time() - t0
        # 밀린 패킷 처리 대기: 처리 수가 0.5초 동안 안 늘면 끝
        last, still = -1, time.time()
        while time.time() - still < 0.5:
            time.sleep(0.05)
            cur = cap.agg.packets + cap.agg.late
            if cur != last:
                last, still = cur, time.time()
        drain = max(0.0, still - t0 - t_send)
        stop.set()
        th.join(10)
    m = re.search(r"Actual: (\d+) packets", res.stdout + res.stderr)
    sent = int(m.group(1)) if m else total
    lags = sorted(cap.lags)
    p95 = lags[int(len(lags) * 0.95)] if lags else 0
    return {"rate": rate, "sent": sent, "send_s": t_send, "got": cap.agg.packets,
            "late": cap.agg.late, "kdrop": cap.k_drops, "kgot": cap.k_packets,
            "drain": drain, "lag_med": lags[len(lags) // 2] if lags else 0, "lag_p95": p95,
            "alerts": bridge.count}


def bench_live(runs: list[Path], rates: list[int], secs: float, clip: bool) -> None:
    if os.geteuid() != 0:
        sys.exit("root 필요: sudo PYTHONPATH=$PWD python3 capture/bench.py live")
    if not shutil.which("tcpreplay"):
        sys.exit("tcpreplay 없음: sudo apt install tcpreplay")
    tmp = Path(tempfile.mkdtemp(prefix="p2bench-"))
    make_veth()
    try:
        for run in runs:
            pcap = tmp / f"{run.name}.pcap"
            n = sample_pcap(run, pcap, 50_000)
            print(f"\n### {run.name} (표본 {n:,}개 반복 재생, 속도마다 {secs:g}초"
                  f"{', --clip 켬' if clip else ''})\n")
            print("| 보낸 속도 (pps) | 보냄 | 처리 | 커널 drop | 늦어서 버림 | 밀림 (초) "
                  "| 기록 지연 중앙/95% (ms) | 판정 |")
            print("|---|---|---|---|---|---|---|---|")
            for rate in rates:
                r = live_once(pcap, rate, secs, clip, tmp)
                ok = r["kdrop"] == 0 and r["drain"] < 1.0 and r["late"] == 0
                print(f"| {rate:,} | {r['sent']:,} | {r['got']:,} | {r['kdrop']:,} | "
                      f"{r['late']:,} | {r['drain']:.2f} | {r['lag_med']:.0f} / {r['lag_p95']:.0f} | "
                      f"{'✅ 견딤' if ok else '❌'} |", flush=True)
    finally:
        sh("ip link del bench0", check=False)
        shutil.rmtree(tmp, ignore_errors=True)
    peak, where = lab_peak_pps()
    print(f"\n실험망 최대 초당 패킷: {peak:,} ({where})")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="캡처 처리 속도 측정 (P2)")
    sub = p.add_subparsers(dest="mode", required=True)
    o = sub.add_parser("offline")
    o.add_argument("runs", nargs="*")
    o.add_argument("--limit", type=int, default=50_000)
    lv = sub.add_parser("live")
    lv.add_argument("runs", nargs="*")
    lv.add_argument("--rates", default="1000,2000,5000,10000,20000")
    lv.add_argument("--secs", type=float, default=8.0)
    lv.add_argument("--clip", action="store_true", help="경보 pcap 버퍼까지 켠 상태로 측정")
    a = p.parse_args()
    runs = [Path(r) for r in a.runs] or default_runs()
    if a.mode == "offline":
        bench_offline(runs, a.limit)
    else:
        bench_live(runs, [int(x) for x in a.rates.split(",")], a.secs, a.clip)
    return 0


if __name__ == "__main__":
    sys.exit(main())
