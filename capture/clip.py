"""☆ 경보 앞뒤 패킷을 pcap으로 저장 (P2, 14주차).

경보마다 `<실험 폴더>/alert_pcaps/<alert_id>.pcap` 하나와 목록 `alert_pcaps/index.jsonl`을 만듭니다.
대시보드(P5)는 index.jsonl을 읽어 경보 옆에 내려받기 링크를 달면 됩니다. Wireshark로 바로 열립니다.

잘라내는 구간 = [근거 창 시작 − PRE, 경보 시각 + POST]   (기본 PRE = POST = 5초)
근거 창 시작 = feature_ts − win  → 공격 흔적이 담긴 창 전체 + 그 앞 PRE초 + 경보 뒤 POST초.

두 가지 경로:
  - 실시간: live.py --clip  (메모리에 최근 패킷을 들고 있다가 POST초가 지나면 파일로 씀)
  - 오프라인: 실험이 끝난 뒤 capture.pcap에서 잘라냄

    python3 capture/clip.py data/runs/<run_id>                 # alerts*.jsonl 전부
    python3 capture/clip.py data/runs/<run_id> --alerts alerts_ai.jsonl --pre 3 --post 10

index.jsonl 한 줄:
  {"alert_id": "rule-000001", "attack": "arp_spoof", "detector": "rule", "alert_ts": …,
   "file": "alert_pcaps/rule-000001.pcap", "start_ts": …, "end_ts": …, "packets": 812, "bytes": 90233}
표준 라이브러리만 씁니다.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.pcapio import read_pcap, write_pcap  # noqa: E402

PRE, POST = 5.0, 5.0
MAX_WIN = 5.0
SUBDIR = "alert_pcaps"


def clip_range(alert: dict, pre: float, post: float) -> tuple[float, float]:
    ts = float(alert["ts"])
    fts = float(alert.get("feature_ts") or ts)
    win = float(alert.get("win") or 0)
    return min(fts - win, ts) - pre, ts + post


def safe_name(alert_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(alert_id)) or "alert"


def _index_line(run_dir: Path, alert: dict, path: Path, start: float, end: float,
                pkts: list) -> dict:
    return {"alert_id": alert.get("alert_id"), "attack": alert.get("attack"),
            "detector": alert.get("detector"), "alert_ts": alert.get("ts"),
            "file": path.relative_to(run_dir).as_posix(),
            "start_ts": round(start, 6), "end_ts": round(end, 6),
            "packets": len(pkts), "bytes": sum(len(d) for _, d in pkts)}


class AlertClipper:
    """실시간용: 최근 패킷 링 버퍼 + 대기 중인 경보 → 시간이 되면 pcap으로."""

    def __init__(self, run_dir: Path, pre: float = PRE, post: float = POST,
                 max_bytes: int = 256 * 1024 * 1024):
        self.run_dir = Path(run_dir)
        self.dir = self.run_dir / SUBDIR
        self.pre, self.post = pre, post
        self.keep = pre + MAX_WIN + post + 2.0        # 버퍼에 남기는 시간(초)
        self.max_bytes = max_bytes                     # 메모리 상한 (넘으면 오래된 것부터 버림)
        self.buf: deque = deque()                      # (ts, bytes)
        self.buf_bytes = 0
        self.pending: list[tuple[dict, float, float]] = []
        self.written: list[dict] = []

    def add(self, ts: float, data: bytes) -> None:
        self.buf.append((ts, data))
        self.buf_bytes += len(data)
        cut = ts - self.keep
        buf = self.buf
        while buf and (buf[0][0] < cut or self.buf_bytes > self.max_bytes):
            self.buf_bytes -= len(buf.popleft()[1])

    def on_alert(self, alert: dict) -> None:
        start, end = clip_range(alert, self.pre, self.post)
        self.pending.append((alert, start, end))

    def due(self, now: float, force: bool = False) -> list[tuple[dict, float, float, list]]:
        """끝 시각이 지난 경보들의 (경보, 시작, 끝, 패킷 목록). 버퍼를 잡은 상태에서 부름."""
        ready, keep = [], []
        for item in self.pending:
            alert, start, end = item
            if force or end <= now:
                pkts = [(t, d) for t, d in self.buf if start <= t <= end]
                ready.append((alert, start, end, pkts))
            else:
                keep.append(item)
        self.pending = keep
        return ready

    def write(self, ready) -> list[dict]:
        """due() 결과를 파일로 (락 밖에서 부름)."""
        if not ready:
            return []
        self.dir.mkdir(parents=True, exist_ok=True)
        lines = []
        with open(self.dir / "index.jsonl", "a", encoding="utf-8") as idx:
            for alert, start, end, pkts in ready:
                path = self.dir / f"{safe_name(alert.get('alert_id'))}.pcap"
                write_pcap(path, pkts)
                line = _index_line(self.run_dir, alert, path, start, end, pkts)
                idx.write(json.dumps(line, ensure_ascii=False) + "\n")
                lines.append(line)
        self.written += lines
        return lines


def clip_offline(run_dir: Path, alert_files: list[Path], pre: float = PRE,
                 post: float = POST) -> list[dict]:
    """capture.pcap을 한 번 훑어 경보마다 구간을 잘라 씀. index.jsonl은 새로 만듦."""
    alerts = []
    for f in alert_files:
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                if rec.get("type") == "alert":
                    alerts.append(rec)
    if not alerts:
        return []
    ranges = [(a, *clip_range(a, pre, post)) for a in alerts]
    lo, hi = min(r[1] for r in ranges), max(r[2] for r in ranges)
    got: list[list] = [[] for _ in ranges]
    for ts, data in read_pcap(run_dir / "capture.pcap"):
        if ts < lo:
            continue
        if ts > hi:
            break
        for i, (_, s, e) in enumerate(ranges):
            if s <= ts <= e:
                got[i].append((ts, data))
    out_dir = run_dir / SUBDIR
    out_dir.mkdir(parents=True, exist_ok=True)
    lines = []
    with open(out_dir / "index.jsonl", "w", encoding="utf-8") as idx:
        for (alert, s, e), pkts in zip(ranges, got):
            path = out_dir / f"{safe_name(alert.get('alert_id'))}.pcap"
            write_pcap(path, pkts)
            line = _index_line(run_dir, alert, path, s, e, pkts)
            idx.write(json.dumps(line, ensure_ascii=False) + "\n")
            lines.append(line)
    return lines


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="경보 앞뒤 패킷 → pcap (P2)")
    p.add_argument("run_dir")
    p.add_argument("--alerts", nargs="*", help="경보 파일 이름 (기본: alerts*.jsonl 전부)")
    p.add_argument("--pre", type=float, default=PRE)
    p.add_argument("--post", type=float, default=POST)
    a = p.parse_args()
    run = Path(a.run_dir)
    if not (run / "capture.pcap").exists():
        sys.exit(f"capture.pcap 없음: {run}")
    files = ([run / f for f in a.alerts] if a.alerts
             else sorted(f for f in run.glob("alerts*.jsonl") if "suppressed" not in f.name))
    lines = clip_offline(run, files, a.pre, a.post)
    for ln in lines:
        print(f"[clip] {ln['file']}  {ln['attack']}  패킷 {ln['packets']}  "
              f"{ln['end_ts'] - ln['start_ts']:.1f}초")
    print(f"[clip] 경보 {len(lines)}개 → {run / SUBDIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
