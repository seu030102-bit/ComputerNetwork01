#!/usr/bin/env python3
"""규모 확장 시험(LAB_TOPO=large) 결과 표: 망 크기, 트래픽 양, 실시간 처리 지연, 프로그램 부하.

    python3 eval/scale_table.py data/runs/*-large_* --load data/scale/load-20261227.jsonl

탐지·차단 시간은 리허설 표(eval/live_stats.py)가 맡고, 여기서는 "망이 커져도 버티는가"를 본다.
- 1초 창마다 판정한 호스트 수와 패킷 수 (features_1s.jsonl)
- 실시간 처리 지연: 1초 창이 닫힌 뒤 특징이 나오기까지 걸린 시간 (extra.lag_ms)
- 프로그램별 CPU·메모리 (eval/load_sample.py 기록을 실험 구간별로 나눔).
  실험마다 프로그램을 새로 켜므로, 켜진 직후(실험 시작 뒤 SKIP초)는 뺀다
"""
from __future__ import annotations

import argparse
import json
import statistics as st
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SKIP = 10.0      # 실험 시작 뒤 이 시간 동안의 부하는 뺀다 (프로그램이 막 켜지는 시간)


def _rows(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def _pct(vals: list[float], q: float) -> float:
    v = sorted(vals)
    return v[int(q * (len(v) - 1))]


def run_traffic(run: Path) -> dict | None:
    """실험 하나의 1초 창 통계. 창이 없으면 None."""
    wins: dict[float, list[dict]] = {}
    for r in _rows(run / "features_1s.jsonl"):
        if r.get("type") == "feat_host":
            wins.setdefault(r["ts"], []).append(r)
    if not wins:
        return None
    hosts = [len(v) for v in wins.values()]
    pkts = [sum(r.get("pkts", 0) for r in v) for v in wins.values()]
    lags = [r["extra"]["lag_ms"] for v in wins.values() for r in v[:1]
            if isinstance(r.get("extra"), dict) and "lag_ms" in r["extra"]]
    return {"hosts": hosts, "pkts": pkts, "lags": lags}


def traffic_table(runs: list[Path]) -> str:
    groups: dict[str, list[dict]] = {}
    for run in runs:
        meta = json.loads((run / "meta.json").read_text(encoding="utf-8"))
        t = run_traffic(run)
        if t:
            groups.setdefault(meta["scenario"], []).append(t)
    out = ["| 장면 | 실험 | 1초 창 호스트 수 (중앙값 / 최대) | 초당 패킷 (중앙값 / 최대) "
           "| 처리 지연 ms (중앙값 / 95% / 최대) |", "|---|---:|---:|---:|---:|"]
    for name in sorted(groups):
        g = groups[name]
        h = [x for t in g for x in t["hosts"]]
        p = [x for t in g for x in t["pkts"]]
        lag = [x for t in g for x in t["lags"]]
        lag_s = (f"{st.median(lag):.0f} / {_pct(lag, 0.95):.0f} / {max(lag):.0f}" if lag else "-")
        out.append(f"| {name} | {len(g)} | {st.median(h):.0f} / {max(h)} | "
                   f"{st.median(p):.0f} / {max(p)} | {lag_s} |")
    return "\n".join(out)


def split_load(load: list[dict], runs: list[Path], skip: float = SKIP) -> dict[str, list[dict]]:
    """부하 기록을 '정상'(공격 없는 장면)과 '공격' 구간으로 나눈다. 실험 밖(정리·준비) 시간은 버린다."""
    spans = []
    for run in runs:
        meta = json.loads((run / "meta.json").read_text(encoding="utf-8"))
        kind = "정상" if "attack=normal" in (meta.get("notes") or "") else "공격"
        spans.append((meta["start_ts"] + skip, meta["end_ts"], kind))
    out: dict[str, list[dict]] = {"정상": [], "공격": []}
    for r in load:
        for a, b, kind in spans:
            if a <= r["ts"] <= b:
                out[kind].append(r)
                break
    return out


def load_table(parts: dict[str, list[dict]]) -> str:
    from eval.load_sample import ROLES
    out = ["| 프로그램 | 정상: CPU 중앙값 / 95% / 최대 | 공격 중: CPU 중앙값 / 95% / 최대 | 메모리 최대 |",
           "|---|---:|---:|---:|"]
    for role in ROLES.values():
        cells, mem = [], 0.0
        for kind in ("정상", "공격"):
            c = sorted(r["cpu"] for r in parts[kind] if r["role"] == role)
            mem = max([mem] + [r["mb"] for r in parts[kind] if r["role"] == role])
            cells.append(f"{st.median(c):.0f}% / {_pct(c, 0.95):.0f}% / {c[-1]:.0f}%" if c else "-")
        if cells != ["-", "-"]:
            out.append(f"| {role} | {cells[0]} | {cells[1]} | {mem:.0f}MB |")
    return "\n".join(out)


def postchecks(runs: list[Path]) -> str:
    import re
    ok = total = n = 0
    for run in runs:
        notes = json.loads((run / "meta.json").read_text(encoding="utf-8")).get("notes") or ""
        m = re.search(r"postcheck=(\d+)/(\d+)", notes)
        if m:
            ok, total, n = ok + int(m[1]), total + int(m[2]), n + 1
    return f"공격 뒤 정상 통신 확인: 실험 {n}회, ping 쌍 {ok}/{total} 성공"


def main() -> None:
    p = argparse.ArgumentParser(description="규모 확장 시험 결과 표")
    p.add_argument("runs", nargs="+", type=Path)
    p.add_argument("--load", type=Path, help="eval/load_sample.py 기록")
    a = p.parse_args()
    runs = sorted(r for r in a.runs if (r / "meta.json").exists())
    if not runs:
        sys.exit("meta.json이 있는 실험 폴더가 없습니다")
    meta = json.loads((runs[0] / "meta.json").read_text(encoding="utf-8"))
    print(f"망: {meta['topology']} · 실험 {len(runs)}회\n")
    print(traffic_table(runs) + "\n")
    print(postchecks(runs) + "\n")
    if a.load:
        print(load_table(split_load(_rows(a.load), runs)))


if __name__ == "__main__":
    main()
