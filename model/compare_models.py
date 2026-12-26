#!/usr/bin/env python3
"""모델을 왜 랜덤 포레스트로 골랐는지, 처음 보는 공격은 얼마나 잡는지 확인하는 오프라인 비교.

    python3 model/compare_models.py --runs-dir data/w13_runs --out model/results/model_compare.md

세 가지를 같은 데이터(13주차 146회)와 같은 학습/검증/평가 분할(tune.split3)로 잰다.

  1. 알고리즘: 랜덤 포레스트, 로지스틱 회귀, 그래디언트 부스팅. 임계치도 tune.choose로 각각 고른다.
  2. 특징 묶음을 하나씩 뺐을 때의 변화 (랜덤 포레스트)
  3. 공격 한 종류를 학습에서 통째로 뺐을 때 그 공격을 잡는지. 분류 모델과,
     정상 트래픽만 배운 이상 탐지(Isolation Forest, 정상 범위 초과)를 비교한다.
     오탐은 평상시(공격 시작 전, 정상 실험)와 공격 중(공격에 반응한 다른 호스트)을 나눠 센다.

평가 실험은 학습에도 임계치 고르기에도 쓰지 않는다.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import read  # noqa: E402
from model import tune  # noqa: E402
from model.dataset import FEATURES, all_runs, build, run_info  # noqa: E402
from model.infer import AiDetector  # noqa: E402
from model.train import keep_rows, make_model  # noqa: E402

SEG = ["src_macs", "new_src_macs", "dhcp_discover", "dhcp_chaddrs", "dhcp_offer", "dhcp_servers", "arp_rep", "tcp_syn"]
DEDUP = 10.0            # 같은 호스트의 경보는 10초에 하나로 센다 (infer.py와 같음)
GROUPS = {
    "ARP": [f for f in FEATURES if f.startswith("arp_")],
    "DHCP": [f for f in FEATURES if f.startswith("dhcp_")],
    "TCP·ICMP 응답": ["tcp_syn", "tcp_synack_in", "tcp_rst_in", "icmp_unreach_in"],
    "목적지 분포": ["dst_ips", "dst_ports", "top_dst_share"],
    "트래픽 양": ["pkts", "bytes"],
}


def algorithms(seed: int, jobs: int) -> dict:
    import numpy as np
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import FunctionTransformer, StandardScaler
    return {
        "랜덤 포레스트 (사용 중)": lambda: make_model(seed).set_params(n_jobs=jobs),
        "로지스틱 회귀": lambda: make_pipeline(
            FunctionTransformer(np.log1p), StandardScaler(),
            LogisticRegression(max_iter=3000, class_weight="balanced")),
        "그래디언트 부스팅": lambda: HistGradientBoostingClassifier(
            random_state=seed, class_weight="balanced"),
    }


class Data:
    """실험 묶음의 행렬. 여러 번 학습하므로 한 번만 읽는다."""

    def __init__(self, runs: list[Path]):
        import numpy as np
        X, y, self.meta = build(runs)
        self.X, self.y = np.array(X, dtype=float), np.array(y)
        keep = np.zeros(len(self.y), dtype=bool)
        keep[keep_rows(self.meta)] = True
        self.keep = keep
        start = {d.name: min((r["start_ts"] for r in read(d / "labels.jsonl")), default=float("inf"))
                 if (d / "labels.jsonl").exists() else float("inf") for d in runs}
        # 공격이 시작되기 전의 창만 "정상만 아는" 모델에 준다
        self.clean = np.array([m["ts"] < start[m["run"]] for m in self.meta]) & (self.y == "normal")
        # 구간(스위치 포트 전체) 특징: 가짜 MAC처럼 호스트 하나로는 안 보이는 이상을 본다
        seg, self.seg_meta = [], []
        for d in runs:
            labs = list(read(d / "labels.jsonl")) if (d / "labels.jsonl").exists() else []
            for w in (1, 5):
                p = d / f"features_{w}s.jsonl"
                for r in read(p) if p.exists() else ():
                    if r.get("type") == "feat_seg":
                        seg.append([float(w)] + [float(r.get(k) or 0) for k in SEG])
                        during = [x["attack"] for x in labs if x["start_ts"] <= r["ts"] <= x["end_ts"] + w]
                        self.seg_meta.append({"run": d.name, "ts": r["ts"], "attack": during[0] if during else None,
                                              "clean": r["ts"] < start[d.name]})
        self.seg = np.array(seg)
        span: dict[str, list[float]] = {}
        for m in self.seg_meta:
            if m["clean"]:
                span.setdefault(m["run"], []).append(m["ts"])
        self.quiet_sec = sum(max(v) - min(v) for v in span.values())      # 공격이 없던 실제 시간


def fit(data: Data, make, feats=FEATURES, without: str | None = None) -> AiDetector:
    cols = [FEATURES.index(f) for f in feats]
    use = data.keep & (data.y != without) if without else data.keep
    clf = make()
    clf.fit(data.X[use][:, cols], data.y[use])
    det = AiDetector(None, 0.5, bundle={"model": clf, "features": list(feats),
                                        "classes": clf.classes_.tolist()})
    det.explain = False
    return det


def score(det: AiDetector, val: list[Path], test: list[Path]) -> dict:
    """검증 실험으로 임계치를 고르고 평가 실험에서 채점."""
    caches = [tune.RunCache(d, det) for d in val]
    chosen, _ = tune.choose(caches, det, [c for c in det.classes if c != "normal"])
    t0 = time.perf_counter()
    tests = [tune.RunCache(d, det) for d in test]
    took = time.perf_counter() - t0
    rows = sum(len(c.recs) for c in tests)
    out = {}
    for name, th in (("0.5", {}), ("tuned", chosen)):
        s = tune.total(tests, det, th, which=("ai",))["ai"]["by_scn"]
        ev = [v for k, v in s.items() if tune.is_evasive(k)]
        times = [t for v in s.values() for t in v["times"]]
        out[name] = {"det": sum(v["detected"] for v in s.values()), "n": sum(v["attacks"] for v in s.values()),
                     "ev": sum(v["detected"] for v in ev), "ev_n": sum(v["attacks"] for v in ev),
                     "fp": sum(v["fp"] for v in s.values()),
                     "time": sum(times) / len(times) if times else None,
                     "missed": sorted(k for k, v in s.items() if v["detected"] < v["attacks"])}
    out["rows"], out["sec"], out["thresholds"] = rows, took, chosen
    return out


def row_alarms(data: Data, hit, seg_hit=None) -> dict:
    """행 단위 판정 → 공격별로 잡은 실험 수, 평상시 오탐, 공격 중 다른 호스트를 지목한 수.

    seg_hit을 주면 호스트를 가리지 않고 망 전체에서 이상이 하나라도 보인 실험(net)도 센다."""
    runs: dict[str, dict] = {}
    last: dict[tuple, float] = {}
    n = {"quiet": 0, "during": 0}

    def alarm(kind: str, key: tuple, ts: float) -> None:
        if last.get((kind, *key), -1e9) <= ts - DEDUP:
            last[(kind, *key)] = ts
            n[kind] += 1

    for i, m in enumerate(data.meta):
        if data.y[i] != "normal":
            r = runs.setdefault(m["run"], {"attack": data.y[i], "hit": False, "net": False})
            r["hit"] |= bool(hit[i])
    for i, m in enumerate(data.meta):
        if not hit[i] or data.y[i] != "normal" or m["ambiguous"]:
            continue
        alarm("quiet" if data.clean[i] else "during", (m["run"], m["mac"]), m["ts"])
    if seg_hit is not None:
        for i, m in enumerate(data.seg_meta):
            if seg_hit[i] and m["attack"] and m["run"] in runs:
                runs[m["run"]]["net"] = True
            elif seg_hit[i] and m["clean"]:
                alarm("quiet", (m["run"], "seg"), m["ts"])
    by: dict[str, list[int]] = {}
    for r in runs.values():
        c = by.setdefault(r["attack"], [0, 0, 0])
        c[0] += r["hit"]
        c[1] += 1
        c[2] += r["hit"] or r["net"]
    return {"by": by, **n}


def classifier_hits(det: AiDetector, data: Data, threshold: float):
    """어떤 공격 이름으로든 확률이 기준을 넘으면 경보로 본다 (이름은 틀려도 됨)."""
    p = det.clf.predict_proba(data.X)
    atk = [i for i, c in enumerate(det.classes) if c != "normal"]
    return p[:, atk].max(axis=1) >= threshold


def iso_hits(train: Data, val: Data, test: Data, seed: int, jobs: int):
    """창 길이별 Isolation Forest. 기준은 검증 실험의 정상 창에서 가장 이상했던 점수."""
    import numpy as np
    from sklearn.ensemble import IsolationForest
    hit = np.zeros(len(test.y), dtype=bool)
    for w in (1.0, 5.0):
        tr, va, te = (d.X[:, 0] == w for d in (train, val, test))
        m = IsolationForest(n_estimators=200, random_state=seed, n_jobs=jobs).fit(train.X[tr & train.clean])
        limit = m.score_samples(val.X[va & val.clean]).min()
        hit[te] = m.score_samples(test.X[te]) < limit
    return hit


def range_hits(train: Data, val: Data, test: Data):
    """정상 창(학습+검증)에서 본 최댓값을 하나라도 넘으면 경보. 가장 단순한 이상 탐지."""
    import numpy as np
    hit = np.zeros(len(test.y), dtype=bool)
    for w in (1.0, 5.0):
        top = np.vstack([d.X[(d.X[:, 0] == w) & d.clean] for d in (train, val)]).max(axis=0)
        te = test.X[:, 0] == w
        hit[te] = (test.X[te] > top).any(axis=1)
    seg = np.zeros(len(test.seg), dtype=bool)
    for w in (1.0, 5.0):
        top = np.vstack([d.seg[(d.seg[:, 0] == w) & np.array([m["clean"] for m in d.seg_meta])]
                         for d in (train, val)]).max(axis=0)
        te = test.seg[:, 0] == w
        seg[te] = (test.seg[te] > top).any(axis=1)
    return hit, seg


def fmt(s: dict) -> str:
    t = f"{s['time']:.2f}" if s["time"] is not None else "—"
    return f"{s['det']}/{s['n']} | {s['ev']}/{s['ev_n']} | {s['fp']} | {t}"


CTX: dict = {}          # 작업 프로세스가 fork로 물려받는 공용 데이터


def task(job: tuple[str, str]):
    kind, name = job
    sp, train, val, test, seed = (CTX[k] for k in ("sp", "train", "val", "test", "seed"))
    algos = algorithms(seed, 1)
    rf = algos["랜덤 포레스트 (사용 중)"]
    if kind == "algo":
        t0 = time.perf_counter()
        det = fit(train, algos[name])
        sec = time.perf_counter() - t0
        return sec, score(det, sp["val"], sp["test"])
    if kind == "drop":
        drop = GROUPS.get(name, [])
        return score(fit(train, rf, [f for f in FEATURES if f not in drop]), sp["val"], sp["test"])["tuned"]
    if kind == "loo":
        det = fit(train, rf, without=name or None)
        return {th: row_alarms(test, classifier_hits(det, test, th)) for th in (0.95, 0.5)}
    if name == "iso":
        return row_alarms(test, iso_hits(train, val, test, seed, 1))
    return row_alarms(test, *range_hits(train, val, test))


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    import multiprocessing as mp

    import sklearn
    p = argparse.ArgumentParser(description="모델 비교, 특징 묶음 제거, 처음 보는 공격")
    p.add_argument("--runs-dir", default=str(ROOT / "data" / "w13_runs"))
    p.add_argument("--out", type=Path)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--workers", type=int, default=4, help="동시에 학습할 모델 수 (Linux)")
    a = p.parse_args()

    runs = all_runs(a.runs_dir)
    sp = tune.split3(runs)
    train, val, test = (Data(sp[k]) for k in ("train", "val", "test"))
    CTX.update(sp=sp, train=train, val=val, test=test, seed=a.seed)
    attacks = sorted(set(train.y) - {"normal"})
    jobs = ([("algo", n) for n in algorithms(a.seed, 1)] + [("drop", n) for n in ("없음", *GROUPS)]
            + [("loo", n) for n in ("", *attacks)] + [("anomaly", "iso"), ("anomaly", "range")])
    with mp.get_context("fork").Pool(a.workers) as pool:
        res = dict(zip(jobs, pool.map(task, jobs, chunksize=1)))

    md = ["# 모델 비교", "",
          f"- 데이터: 13주차 {len(runs)}회. 학습 {len(sp['train'])} / 검증 {len(sp['val'])} / 평가 {len(sp['test'])}회 "
          f"(시나리오마다 시각순, `tune.py`와 같은 분할). scikit-learn {sklearn.__version__}, seed {a.seed}",
          "- 평가 실험은 학습과 임계치 고르기에 쓰지 않았다. 1절과 2절의 오탐은 평가 실험 전체의 틀린 경보 수다.",
          "- 만드는 법: `python3 model/compare_models.py --out model/results/model_compare.md`", "",
          "## 1. 알고리즘", "",
          "| 모델 | 임계치 | 탐지 | 회피 공격 탐지 | 오탐 | 평균 탐지 시간(s) | 학습(s) |",
          "|---|---|---:|---:|---:|---:|---:|"]
    for (kind, name), r in res.items():
        if kind == "algo":
            for th, label in (("0.5", "0.5"), ("tuned", "검증으로 고름")):
                md.append(f"| {name} | {label} | {fmt(r[1][th])} | {r[0]:.1f} |")
    md += ["", "## 2. 특징 묶음을 뺐을 때 (랜덤 포레스트, 검증으로 고른 임계치)", "",
           "| 뺀 특징 | 탐지 | 회피 공격 탐지 | 오탐 | 평균 탐지 시간(s) | 놓친 시나리오 |", "|---|---:|---:|---:|---:|---|"]
    for (kind, name), r in res.items():
        if kind == "drop":
            md.append(f"| {name} | {fmt(r)} | {', '.join(r['missed']) or '—'} |")

    base, iso, top = res["loo", ""][0.95], res["anomaly", "iso"], res["anomaly", "range"]
    loo, loo5 = ({k: res["loo", k][th] for k in attacks} for th in (0.95, 0.5))
    md += ["", "## 3. 처음 보는 공격", "",
           "공격 한 종류를 학습에서 모두 뺀 분류 모델이 그 공격을 아무 이름으로든 경보하는지, "
           "정상 트래픽만 배운 모델이 이상하다고 하는지 비교했다. 실험 단위로 센다. \"공격자 지목\"은 공격자의 창에서 "
           "경보가 난 경우, \"망 이상\"은 스위치 구간 특징까지 보고 공격 중 이상을 하나라도 본 경우다.", "",
           "| 공격 | 분류 모델 (모두 학습, 0.95) | 이 공격만 빼고 학습 (0.95) | 이 공격만 빼고 학습 (0.5) | Isolation Forest, 공격자 지목 | 정상 범위 초과, 공격자 지목 | 정상 범위 초과, 망 이상 |",
           "|---|---:|---:|---:|---:|---:|---:|"]

    def cell(r: dict, ks, j: int = 0) -> str:
        return f"{sum(r['by'][k][j] for k in ks)}/{sum(r['by'][k][1] for k in ks)}"
    for k in attacks:
        md.append(f"| {k} | {cell(base, [k])} | {cell(loo[k], [k])} | {cell(loo5[k], [k])} | {cell(iso, [k])} | {cell(top, [k])} | {cell(top, [k], 2)} |")

    def loo_sum(r: dict) -> str:
        return f"{sum(r[k]['by'][k][0] for k in attacks)}/{sum(r[k]['by'][k][1] for k in attacks)}"

    def loo_rng(r: dict, key: str) -> str:
        v = [x[key] for x in r.values()]
        return str(v[0]) if min(v) == max(v) else f"{min(v)}–{max(v)}"
    md.append(f"| **합계** | {cell(base, attacks)} | {loo_sum(loo)} | {loo_sum(loo5)} | "
              f"{cell(iso, attacks)} | {cell(top, attacks)} | {cell(top, attacks, 2)} |")
    for key, label in (("quiet", f"평상시 오탐 ({test.quiet_sec / 60:.0f}분)"), ("during", "공격 중 공격자가 아닌 호스트 지목")):
        md.append(f"| {label} | {base[key]} | {loo_rng(loo, key)} | {loo_rng(loo5, key)} | {iso[key]} | {top[key]} | — |")
    print("\n".join(md))
    if a.out:
        a.out.write_text("\n".join(md) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
