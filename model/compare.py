"""규칙 vs AI 시나리오별 비교표 (P3, 13주차 ★ 회피 공격 비교).

AI가 학습에 쓰지 않은 실험(metrics_<tag>.json 의 test_runs)마다 AI 경보를 만들고,
P5의 eval/evaluate.py 기준(evaluate_run)으로 규칙·AI를 같이 채점해 시나리오별로 모읍니다.
규칙 경보(alerts_rule.jsonl)는 실험 폴더에 있는 것을 씁니다(없으면 --redo-rules).

    python3 model/train.py --all --runs-dir data/w13_runs --test-last 3 --tag w13
    python3 model/compare.py --metrics model/metrics_w13.json --model model/rf_w13.joblib \
        --runs-dir data/w13_runs --out model/results/w13_compare.md

표의 열
  탐지      공격 구간을 하나라도 맞힌 실험 수 / 공격 실험 수
  탐지시간  공격 시작 → 첫 맞은 경보 (탐지한 실험 평균, 초)
  오탐      틀린 경보 합계 (괄호: 그중 공격 구간 밖 = 정상 구간의 경보)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval.evaluate import evaluate_run  # noqa: E402
from model.dataset import run_info  # noqa: E402
from model.infer import AiDetector, infer_run  # noqa: E402

EVASIVE = ("_slow", "mixed_")


def aggregate(results: list[tuple[str, dict]]) -> dict:
    """[(시나리오, evaluate_run 결과)] → {시나리오: {탐지기: 합계}}."""
    out: dict = {}
    for scn, r in results:
        for det, m in r["per_det"].items():
            a = out.setdefault(scn, {}).setdefault(det, {
                "runs": 0, "attacks": 0, "detected": 0, "det_times": [],
                "fp": 0, "fp_normal": 0, "alerts": 0})
            a["runs"] += 1
            a["attacks"] += m["attacks"]
            a["detected"] += m["detected"]
            a["fp"] += m.get("fp", m["fp_normal"])
            a["fp_normal"] += m["fp_normal"]
            a["alerts"] += m["alerts"]
            if m["det_time"] is not None:
                a["det_times"].append(m["det_time"])
    return out


def render(agg: dict, title: str) -> str:
    def cell(d):
        if d is None:
            return "-", "-", "-"
        det = f"{d['detected']}/{d['attacks']}" if d["attacks"] else "-"
        t = (f"{sum(d['det_times']) / len(d['det_times']):.2f}" if d["det_times"] else "-")
        return det, t, f"{d['fp']} ({d['fp_normal']})"

    lines = [f"## {title}", "",
             "오탐 = 틀린 경보 전체 (괄호: 그중 정상 구간의 경보). 공격 중에 다른 공격·다른 공격자로 판정한 경보도 틀린 경보.",
             "",
             "| 시나리오 | 회피 | 실험 | 규칙 탐지 | AI 탐지 | 규칙 탐지시간(s) | AI 탐지시간(s) | 규칙 오탐 | AI 오탐 |",
             "|---|---|---|---|---|---|---|---|---|"]
    for scn in sorted(agg, key=lambda s: (any(e in s for e in EVASIVE), s)):
        rule, ai = agg[scn].get("rule"), agg[scn].get("ai")
        rd, rt, rf = cell(rule)
        ad, at, af = cell(ai)
        runs = (ai or rule)["runs"]
        ev = "O" if any(e in scn for e in EVASIVE) else ""
        lines.append(f"| {scn} | {ev} | {runs} | {rd} | {ad} | {rt} | {at} | {rf} | {af} |")
    tot = {}
    for det in ("rule", "ai"):
        ds = [agg[s][det] for s in agg if det in agg[s]]
        tot[det] = (sum(d["detected"] for d in ds), sum(d["attacks"] for d in ds),
                    sum(d["fp"] for d in ds), sum(d["fp_normal"] for d in ds))
    lines += ["", f"- 합계: 규칙 탐지 {tot['rule'][0]}/{tot['rule'][1]}, "
                  f"오탐 {tot['rule'][2]} (정상 구간 {tot['rule'][3]}) · "
                  f"AI 탐지 {tot['ai'][0]}/{tot['ai'][1]}, "
                  f"오탐 {tot['ai'][2]} (정상 구간 {tot['ai'][3]})", ""]
    return "\n".join(lines)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="규칙 vs AI 시나리오별 비교 (P3)")
    p.add_argument("--metrics", required=True, help="train.py가 만든 metrics_<tag>.json (test_runs)")
    p.add_argument("--model", required=True)
    p.add_argument("--runs-dir", default=str(ROOT / "data" / "runs"))
    p.add_argument("--threshold", type=float, default=0.5)
    p.add_argument("--redo-rules", action="store_true", help="rules/detect.py로 규칙 경보를 다시 만듦")
    p.add_argument("--title", default=None)
    p.add_argument("--out", default=None, help="표를 저장할 .md")
    a = p.parse_args()

    m = json.loads(Path(a.metrics).read_text(encoding="utf-8"))
    runs = [Path(a.runs_dir) / r for r in m["test_runs"]]
    det = AiDetector(Path(a.model), a.threshold)
    results = []
    for d in runs:
        if not d.is_dir():
            print(f"[compare] 없음, 건너뜀: {d}", file=sys.stderr)
            continue
        if a.redo_rules or not (d / "alerts_rule.jsonl").exists():
            subprocess.run([sys.executable, str(ROOT / "rules" / "detect.py"), str(d)],
                           check=True, stdout=subprocess.DEVNULL)
        infer_run(d, det)
        results.append((run_info(d)["scenario"], evaluate_run(d)))
    title = a.title or f"규칙 vs AI ({Path(a.model).name}, 임계치 {a.threshold}, 평가 실험 {len(results)}개)"
    md = render(aggregate(results), title)
    print(md)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(md, encoding="utf-8")
        print(f"[compare] 저장: {a.out}")


if __name__ == "__main__":
    main()
