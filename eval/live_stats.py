#!/usr/bin/env python3
"""반복 리허설 통계: 기록(labels/alerts/actions)에서 다시 계산한 Wilson 95% 신뢰구간과 사분위.

    python3 eval/live_stats.py --out eval/results/w15/live_repeat_stats.md
    # 고른 표만, 그리고 여러 표를 합친 표를 하나 더
    python3 eval/live_stats.py --md a.md b.md --pool a.md b.md --pool-title "a+b"

data/demo_logs/rehearsal-*.md 의 표에서 실험 폴더를 읽고, 판정은 폴더의 기록으로 다시 한다.
표의 "판정"과 다르면 따로 센다. 정상 대조는 data/normal_baseline 의 경보 수와 길이를 센다.
"""
from __future__ import annotations

import argparse
import json
import statistics as st
from math import sqrt
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def quartiles(v: list[float]) -> tuple[float, float, float]:
    v = sorted(v)
    if len(v) < 2:
        return v[0], v[0], v[0]
    q = st.quantiles(v, n=4, method="inclusive")
    return q[0], st.median(v), q[2]


def jl(p: Path) -> list[dict]:
    if not p.exists():
        return []
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


def parse_rehearsal(md: Path) -> list[dict]:
    rows = []
    for line in md.read_text(encoding="utf-8").replace("\r", "").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not line.startswith("|") or len(cells) < 8 or cells[0] in ("장면", "") or set(cells[0]) <= set("-"):
            continue
        rows.append({"scene": cells[0], "expect": cells[1], "table_pass": cells[2] == "통과", "folder": cells[7]})
    return rows


def metrics(run: Path, expect: str) -> dict:
    if expect == "quiet":       # 정상 대조: 공격 라벨이 없다. 아무것도 막지 않으면 통과
        done = (run / "meta.json").exists()
        blocked = any(x.get("action") == "block" and x.get("ok") for x in jl(run / "actions.jsonl"))
        return {"ok": done and not blocked, "detect": None, "block": None, "missing": not done}
    labs = jl(run / "labels.jsonl")
    if not labs:
        return {"ok": False, "detect": None, "block": None, "missing": True}
    start, atk = labs[0]["start_ts"], labs[0].get("attack")
    rule = [a for a in jl(run / "alerts_rule.jsonl") if a["ts"] >= start]
    ai = [a for a in jl(run / "alerts_ai.jsonl") if a["ts"] >= start]
    main = ai if expect == "ai" else rule
    right = [a for a in main if atk is None or a.get("attack") == atk]
    blocks = [x for x in jl(run / "actions.jsonl") if x.get("action") == "block" and x.get("ok") and x["ts"] >= start]
    detect = min(a["ts"] for a in right) - start if right else None
    block = min(x["ts"] for x in blocks) - start if blocks else None
    if expect == "evade":
        ok = not rule and not ai
    elif expect == "ai":
        ok = bool(right) and bool(blocks) and not rule
    else:
        ok = bool(right) and bool(blocks)
    return {"ok": ok, "detect": detect, "block": block, "missing": False}


def fmt(v: list[float]) -> str:
    if not v:
        return "—"
    a, m, c = quartiles(v)
    return f"{m:.2f} (Q1–Q3 {a:.2f}–{c:.2f}; 범위 {min(v):.2f}–{max(v):.2f})"


def summarize_md(md: Path | list[Path], root: Path, title: str = "") -> list[str]:
    """한 리허설 표의 장면별 통계. 표를 여러 개 주면 같은 장면끼리 합친다."""
    mds = md if isinstance(md, list) else [md]
    groups: dict[tuple[str, str], list[dict]] = {}
    for one in mds:
        for r in parse_rehearsal(one):
            m = metrics(root / r["folder"], r["expect"]) if r["folder"] else {"ok": False, "detect": None, "block": None, "missing": True}
            m["table_pass"] = r["table_pass"]
            groups.setdefault((r["scene"], r["expect"]), []).append(m)
    out = [f"### {title or f'`{mds[0].name}`'}", "", "| 장면 | 기대 | 실행 n | 판정 통과 (95% 신뢰구간) | 탐지 시간 중앙값 | 차단 시간 중앙값 | 표와 기록의 판정 불일치 |", "|---|---|---:|---|---|---|---:|"]
    for (scene, expect), v in groups.items():
        n, k = len(v), sum(x["ok"] for x in v)
        lo, hi = wilson(k, n)
        good = [x for x in v if x["ok"]]
        dt = [x["detect"] for x in good if x["detect"] is not None]
        bt = [x["block"] for x in good if x["block"] is not None]
        mism = sum(x["ok"] != x["table_pass"] for x in v)
        out.append(f"| {scene} | {expect} | {n} | {k}/{n} ({lo*100:.0f}–{hi*100:.0f}%) | {fmt(dt)} | {fmt(bt)} | {mism} |")
    return out + [""]


def normal_summary(root: Path) -> list[str]:
    runs = sorted(root.glob("data/normal_baseline/**/*-normal"))
    runs = [r for r in runs if (r / "labels.jsonl").exists()]
    mins, alerts = 0.0, 0
    for r in runs:
        ts = [x.get("ts") for x in jl(r / "features_1s.jsonl") if x.get("ts")]
        mins += (max(ts) - min(ts)) / 60 if ts else 0
        alerts += len(jl(r / "alerts_rule.jsonl"))
    if not runs or mins == 0:
        return []
    return ["### 정상 대조 (공격 없음)", "",
            f"- 실험 {len(runs)}회, 특징 기록으로 잰 관찰 시간 합계 {mins:.1f}분, 규칙 경보 {alerts}건",
            f"- 경보 0건일 때 95% 상한(3/T, 포아송 가정): 분당 {3 / mins:.3f}건, 즉 약 {mins / 3:.0f}분에 1건 미만",
            "- 이 상한은 이 토폴로지의 정상 트래픽에 대한 것이며, 다른 환경의 오탐률을 말하지 않는다", ""]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", default=str(ROOT))
    p.add_argument("--out", default="")
    p.add_argument("--md", nargs="*", default=None, help="이 표만 쓴다 (기본: data/demo_logs/rehearsal-*.md 전부)")
    p.add_argument("--pool", nargs="*", default=None, help="이 표들을 장면별로 합친 표를 끝에 하나 더 넣는다")
    p.add_argument("--pool-title", default="합친 표")
    a = p.parse_args()
    root = Path(a.root)
    mds = [Path(x) for x in a.md] if a.md is not None else sorted((root / "data" / "demo_logs").glob("rehearsal-*.md"))
    lines = ["# 반복 리허설 통계 (기록에서 재계산)", "",
             "실행 횟수가 작아(대개 5회) 성공률의 95% Wilson 신뢰구간이 넓다. 5/5의 하한은 약 57%이고 10/10의 하한은 약 72%다.",
             "시간은 통과한 실행만 대상으로 하며, 표의 모든 값은 `labels.jsonl`, `alerts_*.jsonl`, `actions.jsonl`에서 다시 계산했다.", ""]
    for md in mds:
        lines += summarize_md(md, root)
    if a.pool:
        lines += summarize_md([Path(x) for x in a.pool], root, a.pool_title)
    lines += normal_summary(root)
    text = "\n".join(lines) + "\n"
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        print(f"저장: {a.out} (리허설 표 {len(mds)}개)")
    else:
        print(text)


if __name__ == "__main__":
    main()
