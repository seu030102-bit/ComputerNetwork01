"""13주차 뒤에 모은 실험망 회피 공격(느린 변형·섞은 공격)에서: 지금 규칙 / 회피 공격을 학습하지 않은 AI / 둘 중 하나.
규칙 경보는 저장된 특징에 지금 규칙을 다시 돌려 만든다. argv: repo model.joblib thresholds.json runs_dir"""
import sys, json, re, collections, statistics
from pathlib import Path
repo = Path(sys.argv[1]); sys.path.insert(0, str(repo)); sys.path.insert(0, str(repo / "eval"))
from model.infer import AiDetector
from model.tune import RunCache, judge, detectors
import rule_compare as rcmp
new = rcmp.load_module("rules_now", repo / "rules/detect.py")
det = AiDetector(Path(sys.argv[2])); det.explain = False
th = json.load(open(sys.argv[3]))["per_attack"]
EVASIVE = re.compile(r"(_slow$|^mixed_)")
WEB = ("dns_", "http_")
agg = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, 0, 0, []]))
fp = collections.Counter(); fpd = collections.Counter(); missed = []
for d in sorted(Path(sys.argv[4]).glob("*/")):
    sc = re.sub(r"^\d{8}-\d{6}-", "", d.name)
    if "real_" in sc or sc.replace("large_", "").startswith(WEB) or not EVASIVE.search(sc.replace("large_", "")) or not (d / "labels.jsonl").exists():
        continue
    rc = RunCache(d, det)
    rc.rule = rcmp.alerts(new, d)
    al = detectors(rc, det, th)
    for w in ("rule", "ai", "or"):
        j = judge(al[w], rc.labels)
        a = agg[sc][w]; a[0] += 1; a[1] += sum(j["attacks"].values()); a[2] += sum(j["detected"].values())
        a[3] += [t for v in j["det_times"].values() for t in v]
        fp[w] += sum(j["fp"].values())
        for k, n in j["fp"].items():
            if n: fpd[(w, sc, k, "평상시" if j["fp_normal"].get(k) else "공격 중")] += n
        if w == "or" and sum(j["detected"].values()) < sum(j["attacks"].values()): missed.append(d.name)
print("| 시나리오 | 실험 | 규칙 | 학습 안 한 AI | 규칙 또는 AI | 탐지 시각 중앙값(s, 둘 중 하나) |")
print("|---|---:|---:|---:|---:|---:|")
tot = collections.Counter()
for sc in sorted(agg):
    r, ai, o = agg[sc]["rule"], agg[sc]["ai"], agg[sc]["or"]
    med = round(statistics.median(o[3]), 2) if o[3] else "-"
    print(f"| {sc} | {r[0]} | {r[2]}/{r[1]} | {ai[2]}/{ai[1]} | {o[2]}/{o[1]} | {med} |")
    for w, x in (("rule", r), ("ai", ai), ("or", o)): tot[w] += x[2]
    tot["n"] += r[1]
print(f"| **합계** | | {tot['rule']}/{tot['n']} | {tot['ai']}/{tot['n']} | **{tot['or']}/{tot['n']}** | |")
print("틀린 경보 (공격 종류·공격자를 틀린 경보 수):", dict(fp))
for k, n in sorted(fpd.items()): print("  FP", k, n)
print("놓친 실험:", missed)
