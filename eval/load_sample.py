#!/usr/bin/env python3
"""탐지·차단 프로그램이 CPU와 메모리를 얼마나 쓰는지 1초마다 잰다 (Linux, 추가 설치 없음).

    python3 eval/load_sample.py --out load.jsonl --duration 600    # 실험과 같이 돌린다
    python3 eval/load_sample.py --report load.jsonl                # 표

CPU는 코어 하나를 100%로 본다. 메모리는 RSS(실제로 올라와 있는 양)다.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics as st
import sys
import time
from pathlib import Path

# 명령줄에 이 글자가 있으면 그 역할로 센다
ROLES = {"sdn.l2_switch": "SDN 컨트롤러", "capture/live.py": "실시간 캡처 + 규칙 탐지",
         "model/live_infer.py": "실시간 AI 판정", "ovs-vswitchd": "가상 스위치 (OVS)"}


def role_of(cmdline: str) -> str | None:
    if "load_sample" in cmdline or cmdline.startswith(("bash", "sudo", "sh ")):
        return None
    return next((r for k, r in ROLES.items() if k in cmdline), None)


def cpu_ticks(stat: str) -> int:
    """/proc/<pid>/stat의 utime+stime. 프로그램 이름에 공백과 괄호가 있어도 맞게 자른다."""
    f = stat.rsplit(")", 1)[1].split()
    return int(f[11]) + int(f[12])


def snapshot() -> dict[int, tuple[str, int, int]]:
    out, page = {}, os.sysconf("SC_PAGE_SIZE")
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            role = role_of((p / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace"))
            if role:
                out[int(p.name)] = (role, cpu_ticks((p / "stat").read_text()),
                                    int((p / "statm").read_text().split()[1]) * page)
        except (OSError, IndexError):      # 읽는 사이에 끝난 프로세스
            continue
    return out


def sample(out: Path, duration: float) -> None:
    hz = os.sysconf("SC_CLK_TCK")
    end = time.time() + duration
    prev, t_prev = snapshot(), time.monotonic()
    with open(out, "a", encoding="utf-8") as fh:
        while time.time() < end:
            time.sleep(1.0)
            cur, t = snapshot(), time.monotonic()
            agg: dict[str, list[float]] = {}
            for pid, (role, ticks, rss) in cur.items():
                if pid in prev:
                    a = agg.setdefault(role, [0.0, 0.0])
                    a[0] += 100 * (ticks - prev[pid][1]) / hz / (t - t_prev)
                    a[1] += rss / 1e6
            for role, (cpu, mb) in agg.items():
                fh.write(json.dumps({"ts": time.time(), "role": role, "cpu": round(cpu, 1),
                                     "mb": round(mb, 1)}, ensure_ascii=False) + "\n")
            fh.flush()
            prev, t_prev = cur, t


def report(rows: list[dict]) -> str:
    by: dict[str, list[dict]] = {}
    for r in rows:
        by.setdefault(r["role"], []).append(r)
    out = ["| 프로그램 | CPU 중앙값 | CPU 95% | CPU 최대 | 메모리 최대 (MB) | 표본(초) |",
           "|---|---:|---:|---:|---:|---:|"]
    for role in [r for r in ROLES.values() if r in by]:
        c = sorted(r["cpu"] for r in by[role])
        out.append(f"| {role} | {st.median(c):.1f}% | {c[int(0.95 * (len(c) - 1))]:.1f}% | {c[-1]:.1f}% | "
                   f"{max(r['mb'] for r in by[role]):.0f} | {len(c)} |")
    return "\n".join(out)


def main() -> None:
    p = argparse.ArgumentParser(description="탐지·차단 프로그램의 CPU, 메모리 측정")
    p.add_argument("--out", type=Path)
    p.add_argument("--duration", type=float, default=60.0)
    p.add_argument("--report", type=Path)
    a = p.parse_args()
    if a.report:
        print(report([json.loads(x) for x in a.report.read_text(encoding="utf-8").splitlines() if x.strip()]))
    elif a.out:
        sample(a.out, a.duration)
    else:
        sys.exit("--out 또는 --report 가 필요합니다")


if __name__ == "__main__":
    main()
