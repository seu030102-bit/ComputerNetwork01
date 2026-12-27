#!/usr/bin/env python3
"""규칙을 바꾸기 전과 뒤의 경보를 저장된 특징으로 다시 계산해 실험마다 비교한다.

    git show <이전 커밋>:rules/detect.py > /tmp/detect_old.py
    python3 eval/rule_compare.py /tmp/detect_old.py data/runs/*

경보 종류별 개수, 또는 공격 시작 뒤 첫 경보 시각(공격 종류가 맞는 것)이 달라진 실험만 출력한다.
실험 폴더의 경보 파일은 건드리지 않는다.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.features import legit_dns_from_meta  # noqa: E402
from common.records import read  # noqa: E402


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def alerts(mod, run: Path) -> list[dict]:
    """rules/detect.py의 detect()와 같은 순서로 판정하되 파일에 쓰지 않는다."""
    feats = []
    for w in (1, 5):
        f = run / f"features_{w}s.jsonl"
        if f.exists():
            feats += list(read(f))
    feats.sort(key=lambda r: r["ts"])
    meta = json.loads((run / "meta.json").read_text(encoding="utf-8"))
    legit_dhcp = {m.lower() for m in (meta.get("dhcp_servers") or [])}
    legit_dns = legit_dns_from_meta(meta)
    dedup, slow, out = mod.Deduper(), mod.SlowRuleState(), []
    for r in feats:
        a = (mod._host_alert(r, legit_dhcp, dedup, slow, legit_dns) if r["type"] == "feat_host"
             else mod._seg_alert(r, dedup))
        if a:
            out.append(a)
    return out


def first_hit(al: list[dict], labels: list[dict]) -> float | None:
    if not labels:
        return None
    t0 = min(x["start_ts"] for x in labels)
    kinds = {x["attack"] for x in labels}
    hits = [a["ts"] - t0 for a in al if a["ts"] >= t0 and a["attack"] in kinds]
    return round(min(hits), 2) if hits else None


def compare(old_path: Path, runs: list[Path]) -> tuple[int, list[dict]]:
    old = load_module("detect_before", old_path)
    new = load_module("detect_after", ROOT / "rules" / "detect.py")
    n, changed = 0, []
    for run in runs:
        if not (run / "meta.json").exists() or not (run / "features_1s.jsonl").exists():
            continue
        n += 1
        lab = run / "labels.jsonl"
        labels = [json.loads(x) for x in lab.read_text(encoding="utf-8").splitlines() if x.strip()] \
            if lab.exists() else []
        a_old, a_new = alerts(old, run), alerts(new, run)
        c_old, c_new = Counter(a["attack"] for a in a_old), Counter(a["attack"] for a in a_new)
        f_old, f_new = first_hit(a_old, labels), first_hit(a_new, labels)
        if c_old != c_new or f_old != f_new:
            changed.append({"run": run.name, "before": dict(c_old), "after": dict(c_new),
                            "first_before": f_old, "first_after": f_new})
    return n, changed


def main() -> None:
    p = argparse.ArgumentParser(description="규칙 변경 전후 경보 비교")
    p.add_argument("old", type=Path, help="이전 rules/detect.py (git show로 꺼낸 파일)")
    p.add_argument("runs", type=Path, nargs="+")
    a = p.parse_args()
    n, changed = compare(a.old, sorted(a.runs))
    print(f"실험 {n}회 중 경보가 달라진 실험 {len(changed)}회")
    for c in changed:
        print(json.dumps(c, ensure_ascii=False))


if __name__ == "__main__":
    main()
