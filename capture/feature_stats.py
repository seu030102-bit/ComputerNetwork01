"""특징 정리 (P2, 13주차): 라벨 붙은 데이터셋으로 특징별 쓸모를 표로 만듭니다.

    python3 capture/feature_stats.py                  # data/dataset/*.csv → capture/FEATURES.md 자동 절 갱신
    python3 capture/feature_stats.py --print          # 파일은 안 바꾸고 화면에만

각 특징마다 계산하는 것 (ambiguous=1 경계 창은 뺌):
  - 정상 창의 평균·p99·최댓값
  - 공격별 "분리도" = 그 공격 창 중 값이 정상 p99보다 큰 비율 (1.0이면 임계치 하나로 깔끔히 나뉨)
  - 항상 0인 특징, 거의 같은 값을 갖는 특징 쌍(상관계수 ≥ 0.98)
  - 누가 쓰는지: P4 규칙(rules/detect.py), P3 모델(model/dataset.py FEATURES)

표준 라이브러리만 씁니다(Windows에서도 실행).
"""

from __future__ import annotations

import argparse
import csv
import math
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

ID_COLS = {"run_id", "scenario", "rep", "ts", "win", "mac", "ip", "sw", "port",
           "known_host", "label", "overlap", "ambiguous", "evasive", "attack_id"}
BEGIN, END = "<!-- feature_stats:begin -->", "<!-- feature_stats:end -->"


def load(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [r for r in csv.DictReader(fh) if r.get("ambiguous", "0") != "1"]


def pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    return s[min(len(s) - 1, int(math.ceil(q * len(s))) - 1)]


def corr(a: list[float], b: list[float]) -> float | None:
    n = len(a)
    ma, mb = sum(a) / n, sum(b) / n
    va = sum((x - ma) ** 2 for x in a)
    vb = sum((y - mb) ** 2 for y in b)
    if va == 0 or vb == 0:
        return None
    return sum((x - ma) * (y - mb) for x, y in zip(a, b)) / math.sqrt(va * vb)


def users() -> dict[str, list[str]]:
    """특징 이름 → 쓰는 곳 목록 (소스에서 이름을 찾아 봄)."""
    out: dict[str, list[str]] = defaultdict(list)
    det = (ROOT / "rules" / "detect.py")
    det_src = det.read_text(encoding="utf-8") if det.exists() else ""
    model_feats: set[str] = set()
    ds = ROOT / "model" / "dataset.py"
    if ds.exists():
        m = re.search(r"FEATURES\s*=\s*\[(.*?)\]", ds.read_text(encoding="utf-8"), re.S)
        if m:
            model_feats = set(re.findall(r'"(\w+)"', m.group(1)))
    return det_src, model_feats


def feature_table(rows: list[dict], kind: str, det_src: str, model_feats: set[str]):
    feats = [c for c in rows[0] if c not in ID_COLS]
    attacks = sorted({r["label"] for r in rows} - {"normal"})
    normal = [r for r in rows if r["label"] == "normal"]
    by_atk = {a: [r for r in rows if r["label"] == a] for a in attacks}

    lines = []
    head = "| 특징 | 정상 평균 | 정상 p99 | 정상 최대 | " + " | ".join(attacks) + " | 쓰는 곳 |"
    lines.append(head)
    lines.append("|" + "---|" * (head.count("|") - 1))
    zero, best = [], {}
    for f in feats:
        nv = [float(r[f] or 0) for r in normal]
        p99 = pct(nv, 0.99)
        cells = []
        for a in attacks:
            av = [float(r[f] or 0) for r in by_atk[a]]
            sep = sum(v > p99 for v in av) / len(av) if av else 0.0
            if sep > best.get(a, (0, ""))[0]:
                best[a] = (sep, f)
            cells.append(f"**{sep:.2f}**" if sep >= 0.9 else (f"{sep:.2f}" if sep > 0 else "·"))
        allv = [float(r[f] or 0) for r in rows]
        if not any(allv):
            zero.append(f)
        use = []
        if re.search(rf"\b{f}\b", det_src):
            use.append("규칙")
        if kind == "host" and f in model_feats:
            use.append("AI")
        mean = sum(nv) / len(nv) if nv else 0.0
        lines.append(f"| `{f}` | {mean:.2f} | {p99:g} | {max(nv) if nv else 0:g} | "
                     + " | ".join(cells) + f" | {', '.join(use) or '-'} |")

    pairs = []
    cols = {f: [float(r[f] or 0) for r in rows] for f in feats}
    for i, f in enumerate(feats):
        for g in feats[i + 1:]:
            c = corr(cols[f], cols[g])
            if c is not None and c >= 0.98:
                pairs.append(f"`{f}`~`{g}` ({c:.3f})")
    return lines, zero, pairs, best, len(normal), {a: len(v) for a, v in by_atk.items()}


def build(ds_dir: Path) -> str:
    det_src, model_feats = users()
    out = []
    for kind in ("host", "seg"):
        for w in (1, 5):
            p = ds_dir / f"{kind}_{w}s.csv"
            if not p.exists():
                continue
            rows = load(p)
            if not rows:
                continue
            lines, zero, pairs, best, n_norm, n_atk = feature_table(rows, kind, det_src, model_feats)
            title = "feat_host (호스트별)" if kind == "host" else "feat_seg (포트 구간별)"
            out.append(f"### {title} · {w}초 창\n")
            out.append(f"정상 창 {n_norm:,}개, 공격 창 "
                       + ", ".join(f"{a} {n}" for a, n in n_atk.items()) + "\n")
            out += lines
            out.append("")
            out.append("- 공격별 가장 잘 가르는 특징: "
                       + ", ".join(f"{a} → `{f}` ({s:.2f})" for a, (s, f) in sorted(best.items())))
            out.append(f"- 실험 데이터에서 항상 0: {', '.join(f'`{z}`' for z in zero) or '없음'}")
            out.append(f"- 거의 같은 값(상관 ≥ 0.98): {', '.join(pairs) or '없음'}")
            out.append("")
    return "\n".join(out)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="특징별 분리도 표 (P2)")
    p.add_argument("--dataset", default=str(ROOT / "data" / "dataset"))
    p.add_argument("--doc", default=str(ROOT / "capture" / "FEATURES.md"))
    p.add_argument("--print", action="store_true", help="문서를 바꾸지 않고 출력만")
    a = p.parse_args()

    body = build(Path(a.dataset))
    if not body:
        sys.exit(f"{a.dataset} 에 host_*/seg_*.csv 가 없습니다 (capture/label.py --all 먼저)")
    if a.print:
        print(body)
        return 0
    doc = Path(a.doc)
    text = doc.read_text(encoding="utf-8")
    if BEGIN not in text or END not in text:
        sys.exit(f"{doc}에 {BEGIN} … {END} 표시가 없습니다")
    pre, rest = text.split(BEGIN, 1)
    _, post = rest.split(END, 1)
    doc.write_text(pre + BEGIN + "\n" + body + "\n" + END + post, encoding="utf-8")
    print(f"[feature_stats] {doc} 갱신")
    return 0


if __name__ == "__main__":
    sys.exit(main())
