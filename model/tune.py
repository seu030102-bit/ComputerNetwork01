"""임계치·혼합 판정 기준 고르기 (P3, 14주차).

13주차 반복 데이터를 시나리오마다 시각순으로 학습 / 검증 / 평가로 나눕니다.

    앞 (n-5)회 → 학습       다음 2회 → 검증(임계치를 여기서만 고름)       마지막 3회 → 평가

평가 3회는 13주차 표(train.py --test-last 3)의 test와 같은 실험이라, 임계치를 고르는 데 쓰지 않습니다.

판정 기준(혼합) = 규칙 경보 + "공격 종류별 임계치를 넘은 AI 경보"를 P5의 OR 혼합(eval/hybrid.combine)으로
합친 것입니다. 규칙 경보는 그대로 믿고(규칙은 오탐 0), AI는 종류마다 다른 기준을 넘어야 인정합니다.
AI 확률에 종류별 가중을 두는 것과 같습니다(가중 투표: 규칙 1표, AI는 확률 ≥ 그 종류의 기준일 때 1표,
1표 이상이면 경보).

종류별 임계치 고르는 법: 검증 실험에서 그 종류의 공격을 **하나도 덜 잡지 않는** 임계치 중 그 종류로 낸
**틀린 경보가 가장 적은** 값. 같으면 높은(보수적인) 값.

    python3 model/tune.py --runs-dir data/w13_runs --out model/thresholds.json      # 회피 공격 학습 안 함
    python3 model/tune.py --runs-dir data/w13_runs --evasive-train --tag w14_seen   # 회피 공격도 학습
    python3 model/tune.py ... --check-runs data/runs/2017*                          # Kitsune로 바깥 확인

출력: model/rf_<tag>.joblib, 임계치 JSON(--out), 평가표 model/results/<tag>.md
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import read  # noqa: E402
from eval.evaluate import GRACE, _in_attack, classify_alert  # noqa: E402
from eval.hybrid import combine  # noqa: E402
from model.dataset import all_runs, build, run_info  # noqa: E402
from model.infer import AiDetector, known_from_run  # noqa: E402
from model.train import keep_rows, make_model  # noqa: E402

EVASIVE = ("_slow", "mixed_")
GRID = [round(0.5 + 0.05 * i, 2) for i in range(10)]          # 0.50 … 0.95


def is_evasive(scn: str) -> bool:
    return any(e in scn for e in EVASIVE)


def split3(runs: list[Path], n_val: int = 2, n_test: int = 3) -> dict[str, list[Path]]:
    by: dict[str, list[Path]] = {}
    for d in runs:
        by.setdefault(run_info(d)["scenario"], []).append(d)
    out = {"train": [], "val": [], "test": []}
    for ds in by.values():
        ds = sorted(ds, key=lambda p: p.name)
        k = len(ds)
        nt = min(n_test, max(k - 1, 0))
        nv = min(n_val, max(k - nt - 1, 0))
        out["test"] += ds[k - nt:] if nt else []
        out["val"] += ds[k - nt - nv:k - nt] if nv else []
        out["train"] += ds[:k - nt - nv]
    return out


def fit(train_runs: list[Path], seed: int = 0, features: str = "base") -> dict:
    import numpy as np
    from model.dataset import CTX_TRANSFORM, FEATURES, FEATURES_CTX, FEATURES_CTX_ONLY
    feats, transform = {"ctx": (FEATURES_CTX, CTX_TRANSFORM), "ctxonly": (FEATURES_CTX_ONLY, CTX_TRANSFORM)
                        }.get(features, (FEATURES, None))
    X, y, meta = build(train_runs, feats, transform)
    keep = keep_rows(meta)
    clf = make_model(seed)
    clf.fit(np.array(X, dtype=float)[keep], np.array(y)[keep])
    out = {"model": clf, "features": feats, "classes": clf.classes_.tolist()}
    if transform:
        out["transform"] = transform
    return out


class RunCache:
    """실험 하나의 기록·확률·규칙 경보·라벨 (임계치를 바꿔 가며 여러 번 판정하려고 한 번만 계산)."""

    def __init__(self, d: Path, det: AiDetector):
        self.dir, self.scenario = d, run_info(d)["scenario"]
        recs = []
        for w in (1, 5):
            f = d / f"features_{w}s.jsonl"
            if f.exists():
                recs += [r for r in read(f) if r.get("type") == "feat_host"]
        self.recs = sorted(recs, key=lambda r: r["ts"])
        from model.dataset import legit_dhcp_of
        det.reset(known_from_run(d), legit_dhcp_of(d))
        self.X = [det.vector(r) for r in self.recs]
        self.P = det.proba(self.X) if self.recs else []
        self.known = known_from_run(d)
        lf = d / "labels.jsonl"
        self.labels = list(read(lf)) if lf.exists() else []
        rf = d / "alerts_rule.jsonl"
        self.rule = list(read(rf)) if rf.exists() else []

    def ai_alerts(self, det: AiDetector, thresholds: dict[str, float]) -> list[dict]:
        det.known, det.thresholds = self.known, thresholds
        det.last.clear()
        det.seq = 0
        det.first_seen.clear()
        det.new_times.clear()
        out = []
        for r, pr, x in zip(self.recs, self.P, self.X):
            a = det.decide(r, pr, x, alert_ts=r["ts"])
            if a:
                out.append(a)
        return out


def judge(alerts: list[dict], labels: list[dict]) -> dict:
    """eval/evaluate.py 와 같은 기준으로 채점하되 공격 종류별로 나눠 셈."""
    res = {"attacks": Counter(), "detected": Counter(), "fp": Counter(), "fp_normal": Counter(),
           "det_times": {}}
    cls = [(a, *classify_alert(a, labels)) for a in alerts]
    for lab in labels:
        c = lab["attack"]
        res["attacks"][c] += 1
        mine = [a for a, k, l in cls if k == "tp" and (l is lab or (
            a["attack"] == c and lab["start_ts"] <= a["ts"] <= lab["end_ts"] + GRACE))]
        if mine:
            res["detected"][c] += 1
            res["det_times"].setdefault(c, []).append(min(a["ts"] for a in mine) - lab["start_ts"])
    for a, k, _ in cls:
        if k == "fp":
            res["fp"][a["attack"]] += 1
            if _in_attack(a["ts"], labels) is None:
                res["fp_normal"][a["attack"]] += 1
    return res


def detectors(rc: RunCache, det: AiDetector, thresholds: dict[str, float]) -> dict[str, list]:
    ai = rc.ai_alerts(det, thresholds)
    return {"rule": rc.rule, "ai": ai, "or": combine(rc.rule, ai, "or"),
            "and": combine(rc.rule, ai, "and")}


def total(caches: list[RunCache], det: AiDetector, thresholds: dict[str, float],
          which=("rule", "ai", "or", "and")) -> dict:
    """{탐지기: {"attacks","detected","fp","fp_normal": Counter, "by_scn": {...}}}"""
    out = {w: {"attacks": Counter(), "detected": Counter(), "fp": Counter(),
               "fp_normal": Counter(), "by_scn": {}} for w in which}
    for rc in caches:
        alerts = detectors(rc, det, thresholds)
        for w in which:
            j = judge(alerts[w], rc.labels)
            for k in ("attacks", "detected", "fp", "fp_normal"):
                out[w][k].update(j[k])
            s = out[w]["by_scn"].setdefault(rc.scenario, {"runs": 0, "attacks": 0, "detected": 0,
                                                          "fp": 0, "fp_normal": 0, "times": []})
            s["runs"] += 1
            s["attacks"] += sum(j["attacks"].values())
            s["detected"] += sum(j["detected"].values())
            s["fp"] += sum(j["fp"].values())
            s["fp_normal"] += sum(j["fp_normal"].values())
            for ts in j["det_times"].values():
                s["times"] += ts
    return out


def choose(caches: list[RunCache], det: AiDetector, classes: list[str]) -> tuple[dict, list[str]]:
    """종류별 임계치: 검증 탐지를 줄이지 않는 값 중 틀린 경보가 가장 적은 값(같으면 높은 값)."""
    rows = {c: [] for c in classes}
    for t in GRID:
        tot = total(caches, det, {c: t for c in classes}, which=("ai",))["ai"]
        for c in classes:
            rows[c].append((t, tot["detected"][c], tot["attacks"][c], tot["fp"][c], tot["fp_normal"][c]))
    chosen, lines = {}, []
    for c in classes:
        best_det = max(r[1] for r in rows[c])
        cand = [r for r in rows[c] if r[1] == best_det]
        pick = min(cand, key=lambda r: (r[3], -r[0]))
        chosen[c] = pick[0]
        lines.append(f"| {c} | " + " | ".join(
            f"{'**' if r[0] == pick[0] else ''}{r[1]}/{r[2]}·{r[3]}{'**' if r[0] == pick[0] else ''}"
            for r in rows[c]) + f" | **{pick[0]}** |")
    head = ("| AI 공격 종류 | " + " | ".join(f"t={t}" for t in GRID) + " | 고른 값 |\n|---|"
            + "---|" * (len(GRID) + 1))
    return chosen, [head] + lines


def render_test(base: dict, tuned: dict) -> list[str]:
    def cell(s):
        if s is None:
            return "-"
        d = f"{s['detected']}/{s['attacks']}" if s["attacks"] else "–"
        return f"{d} · {s['fp']}({s['fp_normal']})"

    scns = sorted(base["rule"]["by_scn"], key=lambda s: (is_evasive(s), s))
    lines = ["| 시나리오 | 회피 | 실험 | 규칙 | AI 0.5 | AI 조정 | OR 0.5 | **OR 조정** | AND 0.5 |",
             "|---|---|---|---|---|---|---|---|---|"]
    for s in scns:
        g = lambda res, w: res[w]["by_scn"].get(s)   # noqa: E731
        lines.append(f"| {s} | {'O' if is_evasive(s) else ''} | {base['rule']['by_scn'][s]['runs']} | "
                     f"{cell(g(base, 'rule'))} | {cell(g(base, 'ai'))} | {cell(g(tuned, 'ai'))} | "
                     f"{cell(g(base, 'or'))} | **{cell(g(tuned, 'or'))}** | {cell(g(base, 'and'))} |")

    def tot(res, w):
        bs = res[w]["by_scn"].values()
        return (f"{sum(x['detected'] for x in bs)}/{sum(x['attacks'] for x in bs)} · "
                f"{sum(x['fp'] for x in bs)}({sum(x['fp_normal'] for x in bs)})")
    lines.append(f"| **합계** | | | {tot(base, 'rule')} | {tot(base, 'ai')} | {tot(tuned, 'ai')} | "
                 f"{tot(base, 'or')} | **{tot(tuned, 'or')}** | {tot(base, 'and')} |")
    return lines


def summary(base: dict, tuned: dict) -> list[str]:
    """탐지기별 합계: 탐지, 회피 탐지, 틀린 경보(정상 구간), 평균 탐지 시간."""
    rows = [("규칙", base, "rule"), ("AI (0.5)", base, "ai"), ("AI (조정)", tuned, "ai"),
            ("OR (0.5)", base, "or"), ("**OR (조정) = 최종 기준**", tuned, "or"), ("AND (0.5)", base, "and")]
    out = ["| 탐지기 | 탐지 | 회피 공격 탐지 | 틀린 경보 (정상 구간) | 평균 탐지 시간(s) |",
           "|---|---|---|---|---|"]
    for name, res, w in rows:
        bs = res[w]["by_scn"]
        det = sum(x["detected"] for x in bs.values())
        att = sum(x["attacks"] for x in bs.values())
        ev = [x for s, x in bs.items() if is_evasive(s)]
        times = [t for x in bs.values() for t in x["times"]]
        mt = f"{sum(times) / len(times):.2f}" if times else "-"
        out.append(f"| {name} | {det}/{att} | {sum(x['detected'] for x in ev)}/{sum(x['attacks'] for x in ev)} | "
                   f"{sum(x['fp'] for x in bs.values())} ({sum(x['fp_normal'] for x in bs.values())}) | {mt} |")
    return out


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    import sklearn
    import joblib
    p = argparse.ArgumentParser(description="임계치·혼합 기준 고르기 (P3, 14주차)")
    p.add_argument("--runs-dir", default=str(ROOT / "data" / "w13_runs"))
    p.add_argument("--evasive-train", action="store_true",
                   help="회피 공격(*_slow, mixed_*)도 학습에 넣음 (기본: 안 넣음 = 규칙과 같은 조건)")
    p.add_argument("--tag", default="w14")
    p.add_argument("--out", default=None, help="고른 임계치를 저장할 JSON (예: model/thresholds.json)")
    p.add_argument("--check-runs", nargs="*", default=[],
                   help="바깥 확인용 실험 폴더(예: Kitsune). 임계치 고르기에는 안 씀")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--extra-normal", nargs="*", default=[],
                   help="학습에 더할 정상 전용 실험(공격 없음). 예: 정상 기기 DHCP 접속, 정상 10분 (15주차)")
    p.add_argument("--features", choices=["base", "ctx", "ctxonly"], default="base",
                   help="ctx: 실패한 SYN, 최근 60초 합, 등록 DHCP 서버 여부를 더하고 log1p로 바꿈 (15주차)")
    a = p.parse_args()

    runs = all_runs(a.runs_dir)
    sp = split3(runs)
    train = [d for d in sp["train"] if a.evasive_train or not is_evasive(run_info(d)["scenario"])]
    train += [Path(x) for x in a.extra_normal]
    print(f"[tune] 학습 {len(train)}개 / 검증 {len(sp['val'])}개 / 평가 {len(sp['test'])}개 실험"
          f" (회피 학습: {'예' if a.evasive_train else '아니오'}, scikit-learn {sklearn.__version__})")
    bundle = fit(train, a.seed, a.features)
    model_path = ROOT / "model" / f"rf_{a.tag}.joblib"
    joblib.dump(bundle, model_path)
    det = AiDetector(None, 0.5, bundle=bundle)
    det.explain = False                         # 고르기·채점에는 근거가 필요 없음
    attacks = [c for c in bundle["classes"] if c != "normal"]

    val = [RunCache(d, det) for d in sp["val"]]
    chosen, grid_md = choose(val, det, attacks)
    print("\n[검증] 종류별: 탐지/공격·틀린 경보 (굵게 = 고른 값)")
    print("\n".join(grid_md))

    test = [RunCache(d, det) for d in sp["test"]]
    base = total(test, det, {})
    tuned = total(test, det, chosen)
    test_md = render_test(base, tuned)
    sum_md = summary(base, tuned)
    print("\n[평가] 탐지/공격 · 틀린 경보(정상 구간)")
    print("\n".join(test_md))
    print("\n[평가 합계]")
    print("\n".join(sum_md))

    ext_md = []
    if a.check_runs:
        chk = [RunCache(Path(d), det) for d in a.check_runs]
        eb, et = total(chk, det, {}), total(chk, det, chosen)
        ext_md = render_test(eb, et)
        print("\n[바깥 확인] (임계치 고르기에 안 쓴 실험)")
        print("\n".join(ext_md))

    doc = {
        "default": 0.5, "per_attack": chosen,
        "how": "검증 실험(시나리오별 앞 5회 다음 2회)에서 탐지를 줄이지 않는 값 중 틀린 경보 최소, 같으면 높은 값",
        "model": model_path.name, "evasive_train": a.evasive_train, "features": a.features,
        "extra_normal": sorted(Path(x).name for x in a.extra_normal),
        "runs_dir": str(Path(a.runs_dir).name), "sklearn": sklearn.__version__,
        "val_runs": len(val), "test_runs": len(test),
    }
    if a.out:
        Path(a.out).write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"\n[저장] {a.out}")
    md = [f"# 임계치·혼합 기준 ({a.tag})", "",
          f"- 회피 공격 학습: {'예' if a.evasive_train else '아니오'} · 특징: {a.features} · 학습 {len(train)} / 검증 {len(val)} / "
          f"평가 {len(test)} 실험 · scikit-learn {sklearn.__version__}",
          f"- 고른 임계치: {json.dumps(chosen, ensure_ascii=False)}", "",
          "## 검증: 종류별 탐지/공격·틀린 경보", "", *grid_md, "",
          "## 평가 합계", "", *sum_md, "",
          "## 평가 (탐지/공격 · 틀린 경보(정상 구간))", "", *test_md, ""]
    if ext_md:
        md += ["## 바깥 확인 (임계치 고르기에 안 쓴 실험)", "", *ext_md, ""]
    out_md = ROOT / "model" / "results" / f"{a.tag}.md"
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text("\n".join(md), encoding="utf-8")
    print(f"[저장] {model_path.relative_to(ROOT)}, {out_md.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
