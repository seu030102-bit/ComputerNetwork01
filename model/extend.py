#!/usr/bin/env python3
"""DNS 스푸핑·HTTP 플러드까지 학습한 확장 모델 (rf_ext). 기존 rf_w14_seen은 바꾸지 않는다.

    python3 model/extend.py --new data/runs/<학습용> ... --test data/runs/<평가용> ... \\
        --normal-train data/normal_baseline/<...> --normal-test data/normal_baseline/<...> \\
        --out model/results/extend.md

  - 특징: 기존 20개 + http_req(HTTP 요청 수). 13주차 기록에는 이 값이 없어 0으로 들어간다.
  - 학습: 13주차 학습 실험 + 새 실험. 새 실험은 시나리오마다 시각순 앞쪽을 학습, 마지막 2회를 임계치 고르기에 쓴다.
  - 평가: 13주차 평가 45회(기존 공격이 나빠지지 않았는지)와, 학습 뒤에 새로 잰 실험(--test)을 따로 채점한다.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from model import tune  # noqa: E402
from model.dataset import FEATURES, all_runs, build, run_info  # noqa: E402
from model.infer import AiDetector  # noqa: E402
from model.train import keep_rows, make_model  # noqa: E402

EXT = [*FEATURES, "http_req"]


def split_new(runs: list[Path], n_val: int = 2) -> tuple[list[Path], list[Path]]:
    by: dict[str, list[Path]] = {}
    for d in runs:
        by.setdefault(run_info(d)["scenario"], []).append(d)
    train, val = [], []
    for ds in by.values():
        ds = sorted(ds, key=lambda p: p.name)
        k = min(n_val, len(ds) - 1)
        train += ds[:len(ds) - k]
        val += ds[len(ds) - k:]
    return train, val


def fit(runs: list[Path], seed: int, jobs: int) -> AiDetector:
    import numpy as np
    X, y, meta = build(runs, EXT)
    keep = keep_rows(meta)
    clf = make_model(seed).set_params(n_jobs=jobs)
    clf.fit(np.array(X, dtype=float)[keep], np.array(y)[keep])
    det = AiDetector(None, 0.5, bundle={"model": clf, "features": EXT, "classes": clf.classes_.tolist()})
    det.explain = False
    return det


def table(det: AiDetector, th: dict, runs: list[Path]) -> list[str]:
    s = tune.total([tune.RunCache(d, det) for d in runs], det, th, which=("rule", "ai", "or"))
    out = ["| 시나리오 | 실험 | 규칙 | 확장 AI | 규칙+AI | AI 틀린 경보 (평상시) | AI 탐지 중앙값(s) |",
           "|---|---:|---:|---:|---:|---:|---:|"]
    cell = lambda x: f"{x['detected']}/{x['attacks']}" if x["attacks"] else "—"      # noqa: E731
    tot = {w: [0, 0] for w in ("rule", "ai", "or")}
    fp = [0, 0]
    for k in sorted(s["ai"]["by_scn"]):
        r, a, o = (s[w]["by_scn"][k] for w in ("rule", "ai", "or"))
        for w, x in (("rule", r), ("ai", a), ("or", o)):
            tot[w][0] += x["detected"]
            tot[w][1] += x["attacks"]
        fp[0] += a["fp"]
        fp[1] += a["fp_normal"]
        t = sorted(a["times"])
        out.append(f"| {k} | {a['runs']} | {cell(r)} | {cell(a)} | {cell(o)} | {a['fp']} ({a['fp_normal']}) | "
                   f"{f'{t[len(t) // 2]:.2f}' if t else '—'} |")
    out.append(f"| **합계** | {len(runs)} | " + " | ".join("{}/{}".format(*tot[w]) for w in ("rule", "ai", "or"))
               + f" | {fp[0]} ({fp[1]}) | |")
    return out


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    import joblib
    import sklearn
    p = argparse.ArgumentParser(description="DNS·HTTP까지 학습한 확장 모델")
    p.add_argument("--runs-dir", default=str(ROOT / "data" / "w13_runs"))
    for k in ("--new", "--test", "--normal-train", "--normal-test"):
        p.add_argument(k, nargs="*", type=Path, default=[])
    p.add_argument("--out", type=Path)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--jobs", type=int, default=4)
    a = p.parse_args()
    seen = {d.resolve() for d in (*a.new, *a.normal_train)}
    if seen & {d.resolve() for d in (*a.test, *a.normal_test)}:
        sys.exit("학습용과 평가용 실험이 겹칩니다")

    old = tune.split3(all_runs(a.runs_dir))
    new_train, new_val = split_new(a.new)
    det = fit(old["train"] + new_train + a.normal_train, a.seed, a.jobs)
    attacks = [c for c in det.classes if c != "normal"]
    th, _ = tune.choose([tune.RunCache(d, det) for d in old["val"] + new_val], det, attacks)
    joblib.dump({"model": det.clf, "features": EXT, "classes": det.classes}, ROOT / "model" / "rf_ext.joblib")
    (ROOT / "model" / "thresholds_ext.json").write_text(json.dumps(
        {"default": 0.5, "per_attack": th, "model": "rf_ext.joblib", "sklearn": sklearn.__version__},
        ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md = ["# DNS·HTTP까지 학습한 확장 모델", "",
          f"- 학습: 13주차 {len(old['train'])}회 + DNS·HTTP {len(new_train)}회 + 정상 {len(a.normal_train)}회. "
          f"임계치: 13주차 검증 {len(old['val'])}회 + DNS·HTTP {len(new_val)}회",
          f"- 고른 임계치: {json.dumps(th, ensure_ascii=False)} (scikit-learn {sklearn.__version__}, seed {a.seed})", "",
          "## 1. 새로 잰 실험 (학습과 임계치에 쓰지 않음)", ""]
    if a.test or a.normal_test:
        md += table(det, th, [*a.test, *a.normal_test])
    md += ["", "## 2. 기존 공격 (13주차 평가 45회)", "", *table(det, th, old["test"]), ""]
    print("\n".join(md))
    if a.out:
        a.out.write_text("\n".join(md), encoding="utf-8")


if __name__ == "__main__":
    main()
