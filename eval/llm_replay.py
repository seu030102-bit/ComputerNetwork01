#!/usr/bin/env python3
"""저장된 실험의 특징을 실시간과 같은 순서로 LLM 탐지기에 다시 넣어 본다 (Mininet 불필요, API 키 필요).

    python3 eval/llm_replay.py data/runs/*-arp_spoof data/runs/*-dhcp_join_*

LLM은 한 번에 창 하나만 보므로, 실제 응답 시간만큼 가상 시계를 보내고 그동안 쌓인 창 가운데
우선순위가 가장 높은 것을 다음에 묻는다(capture/live.py의 LlmBridge와 같은 순서). 규칙 대체는 끈다.
차단은 흉내 내지 않으므로 실시간 결과가 아니다. 첫 번째 맞는 경보가 나오면 그 실험은 끝낸다.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import read  # noqa: E402
from llm.client import RateLimiter, default_rpm  # noqa: E402
from llm.detect import LlmDetector, queue_priority  # noqa: E402

LAG = 0.4       # 창이 끝나고 특징이 나오기까지 (실시간 기록의 중앙값 약 0.36초)
GRACE = 5.0


class Paced:
    """여러 실험을 나란히 재생해도 실제 API 한도를 넘지 않게 호출을 줄 세운다. 대기는 응답 시간에서 뺀다."""

    def __init__(self, client, rpm: int):
        self._client, self.rpm, self.messages = client, rpm, self
        self._gate, self._lock, self._local = RateLimiter(rpm), threading.Lock(), threading.local()

    def create(self, **kw):
        while True:
            with self._lock:
                if self._gate.ready(time.time()):
                    self._gate.note(time.time())
                    break
            time.sleep(0.5)
        t0 = time.monotonic()
        try:
            return self._client.messages.create(**kw)
        finally:
            self._local.latency = time.monotonic() - t0

    def last_latency(self) -> float:
        return self._local.latency


def replay(run: Path, client) -> dict:
    meta = json.loads((run / "meta.json").read_text(encoding="utf-8"))
    labels = list(read(run / "labels.jsonl"))
    if labels:
        start, end = labels[0]["start_ts"], labels[0]["end_ts"] + GRACE
    else:
        start, end = float(re.search(r"event_start=([0-9.]+)", meta["notes"])[1]), float("inf")
    want = {lab["attack"] for lab in labels}
    feats = sorted((r for w in (1, 5) for r in read(run / f"features_{w}s.jsonl")),
                   key=lambda r: r["ts"])
    det = LlmDetector(client=client, fallback=False)
    quota = RateLimiter(client.rpm)
    now, seq, waiting = 0.0, 0, []
    out = {"run": run.name, "scene": run.name.split("-", 2)[2], "want": sorted(want), "calls": 0,
           "failed": 0, "detect": None, "wrong": [], "error": ""}
    i = 0
    while i < len(feats) or waiting:
        if not waiting:
            now = max(now, feats[i]["ts"] + LAG)
        while i < len(feats) and feats[i]["ts"] + LAG <= now:
            rec = det.remember(feats[i])
            i += 1
            p = queue_priority(rec)
            if p > 0:
                seq += 1
                waiting.append((-p, seq, rec))
        if now > end:
            break
        if not waiting:
            continue
        if not quota.ready(now):            # 실시간이면 여기서 기다리는 동안 새 창이 쌓인다
            now += 0.2
            continue
        waiting.sort(key=lambda x: x[:2])
        rec = waiting.pop(0)[2]
        got = det.feed(rec)
        if got["source"] == "skip":
            continue
        quota.note(now)
        now += client.last_latency()
        out["calls"] += 1
        out["failed"] += got["source"] == "llm_fail"
        alert = got["alert"]
        if not alert:
            continue
        if alert["attack"] in want and now >= start:
            out["detect"] = round(now - start, 2)
            break
        out["wrong"].append([round(now - start, 1), alert["attack"], alert["summary"][:80]])
    return out


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("runs", nargs="+", type=Path)
    p.add_argument("--jobs", type=int, default=6)
    p.add_argument("--out", type=Path, help="결과 JSONL")
    a = p.parse_args()
    from llm.analyst import default_model, make_client
    client = make_client()
    if client is None:
        sys.exit("API 키가 없습니다 (llm/README.md)")
    client = Paced(client, default_rpm(getattr(client, "_provider", None)))

    def one(run: Path) -> dict:
        try:
            return replay(run, client)
        except Exception as exc:  # noqa: BLE001
            return {"run": run.name, "scene": run.name.split("-", 2)[2], "want": [], "calls": 0,
                    "failed": 0, "detect": None, "wrong": [], "error": repr(exc)}

    with ThreadPoolExecutor(a.jobs) as ex:
        res = list(ex.map(one, a.runs))
    if a.out:
        a.out.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in res), encoding="utf-8")
    print(f"모델 {default_model()}")
    print("| 장면 | 실행 | LLM이 맞게 탐지 | 탐지 시간 (초) | 틀린 경보 | 호출 (실패) |")
    print("|---|---:|---:|---|---|---:|")
    for scene in dict.fromkeys(r["scene"] for r in res):
        v = [r for r in res if r["scene"] == scene]
        t = sorted(r["detect"] for r in v if r["detect"] is not None)
        hit = f"{len(t)}/{len(v)}" if v[0]["want"] else "정상 장면"
        wrong = Counter(w[1] for r in v for w in r["wrong"])
        print(f"| {scene} | {len(v)} | {hit} | {', '.join(f'{x:.1f}' for x in t) or '—'} | "
              f"{', '.join(f'{k} {n}' for k, n in wrong.items()) or '0'} | "
              f"{sum(r['calls'] for r in v)} ({sum(r['failed'] for r in v)}) |")
    for r in res:
        if r["error"]:
            print("오류:", r["run"], r["error"])


if __name__ == "__main__":
    main()
