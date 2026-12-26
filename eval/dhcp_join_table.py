#!/usr/bin/env python3
"""정상 DHCP 동시 접속 실험(dhcp_join_N)의 오탐 표. 실험 폴더 기록과 capture.pcap에서 다시 센다.

    python3 eval/dhcp_join_table.py data/runs/*-dhcp_join_*

경보·차단은 전부 오탐이다. "주소 받음"은 캡처에서 서버 ACK를 받은 서로 다른 기기 MAC 수.
"""
from __future__ import annotations

import json
import re
import struct
import sys
from collections import defaultdict
from pathlib import Path


def jl(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


def acked(pcap: Path) -> int | None:
    """서버 ACK(option 53 = 5)를 받은 새 기기(00:16:3e) 수. pcap이 없으면 None."""
    if not pcap.exists():
        return None
    b = pcap.read_bytes()
    if len(b) < 24:
        return None
    end = "<" if b[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    i, macs = 24, set()
    while i + 16 <= len(b):
        n = struct.unpack(end + "I", b[i + 8:i + 12])[0]
        f = b[i + 16:i + 16 + n]
        i += 16 + n
        if len(f) < 285 or f[12:14] != b"\x08\x00" or f[23] != 17 or f[34:36] != b"\x00\x43":
            continue
        boot = f[42:]
        if boot[0] == 2 and boot[28:31] == b"\x00\x16\x3e" and b"\x35\x01\x05" in boot[240:]:
            macs.add(boot[28:34])
    return len(macs)


def row(run: Path) -> dict | None:
    meta_p = run / "meta.json"
    if not meta_p.exists():
        return None
    meta = json.loads(meta_p.read_text(encoding="utf-8"))
    hit = re.search(r"event_start=([\d.]+)", meta.get("notes") or "")
    name = re.fullmatch(r"dhcp_join_(\d+)", meta.get("scenario") or "")
    if not hit or not name:
        return None
    s = float(hit.group(1))
    rule = [a["ts"] - s for a in jl(run / "alerts_rule.jsonl")]
    ai = [a["ts"] - s for a in jl(run / "alerts_ai.jsonl")]
    blk = [x for x in jl(run / "actions.jsonl") if x.get("action") == "block" and x.get("ok")]
    return {"n": int(name.group(1)), "rule": len(rule), "ai": len(ai),
            "block": min((x["ts"] - s for x in blk), default=None),
            "acked": acked(run / "capture.pcap"), "run": run.name,
            "captured": (run / "features_1s.jsonl").stat().st_size > 0}


def main() -> None:
    g = defaultdict(list)
    for d in sys.argv[1:]:
        r = row(Path(d))
        if r and r["captured"]:
            g[r["n"]].append(r)
    print("| 새 기기 수 | 실행 | 규칙 경보가 난 실행 | AI 경보가 난 실행 | 정상 포트를 막은 실행 | 막은 시각(초) | 주소를 받은 기기 |")
    print("|---:|---:|---:|---:|---:|---|---|")
    for n, v in sorted(g.items()):
        t = ", ".join(f"{r['block']:.1f}" for r in v if r["block"] is not None) or "—"
        got = [r["acked"] for r in v if r["acked"] is not None]
        print(f"| {n} | {len(v)} | {sum(r['rule'] > 0 for r in v)} | {sum(r['ai'] > 0 for r in v)} | "
              f"{sum(r['block'] is not None for r in v)} | {t} | {sum(got)}/{n * len(got)} |")


if __name__ == "__main__":
    main()
