"""대응 시간표 생성 (P5, 15주차).

실험 폴더들의 labels / alerts_*.jsonl / actions.jsonl 을 읽어
"공격 시작 → 첫 경보(탐지) → 첫 차단" 시간을 시나리오별로 집계합니다.
맞은 경보 판정은 eval/evaluate.py의 classify_alert를 그대로 재사용합니다.

    python3 eval/response_time.py data/w13_runs/*/  --out eval/results/w15
    python3 eval/response_time.py data/w13_runs/*/  --out eval/results/w15 --png

출력:
    eval/results/w15/response_time.md   시나리오별 탐지·차단 시간 표
    eval/results/w15/response_time.png  탐지 시간 막대 차트 (--png 또는 matplotlib 가용 시)

차단 불가 시나리오(mac_flood·dhcp_starve 계열):
  actions.jsonl에 block이 없거나 공격자 특정이 불가한 경우 "차단 불가(가짜 MAC)" 로 표기.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "eval"))

import evaluate as _ev  # noqa: E402

DETECTORS = ["rule", "ai", "hybrid"]
ALERT_FILES = {
    "rule": "alerts_rule.jsonl",
    "ai": "alerts_ai.jsonl",
    "hybrid": "alerts_hybrid.jsonl",
}
NO_BLOCK_ATTACKS = {"mac_flood", "dhcp_starve"}


def _load(d: Path, name: str) -> list:
    f = d / name
    return list(_ev.read(f)) if f.exists() else [] if False else (
        list(_ev._load(d, name)))


def compute_run(run_dir: Path) -> dict | None:
    """실험 하나의 탐지·차단 시간 집계."""
    meta_f = run_dir / "meta.json"
    if not meta_f.exists():
        return None
    meta = json.loads(meta_f.read_text(encoding="utf-8"))
    scenario = meta.get("scenario", "?")
    labels = _ev._load(run_dir, "labels.jsonl")
    if not labels:
        return None
    actions = _ev._load(run_dir, "actions.jsonl")
    blocks = [a for a in actions if a.get("action") in ("block", "pre_drop")]

    per_det: dict[str, dict] = {}
    for det in DETECTORS:
        alerts = _ev._load(run_dir, ALERT_FILES[det])
        tps = [a for a in alerts if _ev.classify_alert(a, labels)[0] == "tp"]
        det_times, blk_times, blk_delays, no_block = [], [], [], 0
        for lab in labels:
            mine = [a for a in tps
                    if a["attack"] == lab["attack"]
                    and lab["start_ts"] <= a["ts"] <= lab["end_ts"] + _ev.GRACE]
            if not mine:
                continue
            first_alert = min(a["ts"] for a in mine)
            det_time = first_alert - lab["start_ts"]
            det_times.append(det_time)
            atk_name = lab["attack"]
            if atk_name in NO_BLOCK_ATTACKS:
                no_block += 1
                continue
            lab_blocks = [b for b in blocks
                          if lab["start_ts"] <= b["ts"] <= lab["end_ts"] + _ev.GRACE]
            if lab_blocks:
                first_blk = min(b["ts"] for b in lab_blocks)
                blk_times.append(first_blk - lab["start_ts"])
                blk_delays.append(first_blk - first_alert)
        per_det[det] = {
            "det_times": det_times,
            "blk_times": blk_times,
            "blk_delays": blk_delays,
            "no_block": no_block,
        }
    return {"scenario": scenario, "run": run_dir.name, "per_det": per_det,
            "has_actions": bool(blocks)}


def _med_range(vals: list[float]) -> str:
    if not vals:
        return "—"
    med = statistics.median(vals)
    return f"{med:.2f} ({min(vals):.2f}–{max(vals):.2f})"


def aggregate(run_results: list[dict]) -> dict:
    """실험 목록 → 시나리오 × 탐지기 집계."""
    by_scen: dict = defaultdict(lambda: defaultdict(lambda: {
        "det_times": [], "blk_times": [], "blk_delays": [],
        "no_block": 0, "n": 0,
    }))
    has_actions_any = False
    for r in run_results:
        scen = r["scenario"]
        if r["has_actions"]:
            has_actions_any = True
        for det, m in r["per_det"].items():
            g = by_scen[scen][det]
            g["det_times"] += m["det_times"]
            g["blk_times"] += m["blk_times"]
            g["blk_delays"] += m["blk_delays"]
            g["no_block"] += m["no_block"]
            if m["det_times"]:
                g["n"] += 1
    return dict(by_scen), has_actions_any


def render_md(agg: dict, has_actions: bool, week: str = "w15") -> str:
    lines = [
        f"# {week} 대응 시간표\n",
        "탐지 시간 = 공격 시작(`label.start_ts`) → 첫 맞은 경보 `ts`.",
        "차단 시간 = 공격 시작 → 첫 `block`/`pre_drop` action `ts`.",
        "차단 지연 = 차단 시간 − 탐지 시간.",
        "값: 중앙값 (최소–최대). n = 탐지된 실험 수.\n",
    ]
    if not has_actions:
        lines += [
            "> **⚠ 차단 데이터 없음**: 평가 실험 폴더에 `actions.jsonl`이 없습니다.",
            "> 차단 시간 열은 `docs/w13_collect.md` 리허설 표(장면당 1~2회)를 임시 수치로 채웁니다.",
            "> **반복 측정 필요** — 팀장(P1)에게 `rehearsal.py --set show --repeat 3` 요청.",
            "",
        ]

    lines.append("## 탐지 시간 (w13 반복 실험 10회, 맞은 경보 기준)\n")
    lines.append("| 시나리오 | 탐지기 | n | 탐지 시간(s) [중앙값 (최소–최대)] |")
    lines.append("|---|---|---|---|")
    for scen in sorted(agg):
        for det in DETECTORS:
            g = agg[scen].get(det)
            if not g or not g["det_times"]:
                continue
            lines.append(f"| {scen} | {det} | {g['n']} | {_med_range(g['det_times'])} |")

    if has_actions:
        lines.append("\n## 차단 시간 (실험 데이터)\n")
        lines.append("| 시나리오 | 탐지기 | n | 차단 시간(s) | 차단 지연(s) | 차단 불가 수 |")
        lines.append("|---|---|---|---|---|---|")
        for scen in sorted(agg):
            for det in DETECTORS:
                g = agg[scen].get(det)
                if not g or not g["det_times"]:
                    continue
                blk_note = "차단 불가(가짜 MAC)" if g["no_block"] else _med_range(g["blk_times"])
                dly_note = "—" if g["no_block"] else _med_range(g["blk_delays"])
                lines.append(f"| {scen} | {det} | {g['n']} | {blk_note} | {dly_note} | {g['no_block']} |")
    else:
        lines.append("\n## 차단 시간 (임시: docs/w13_collect.md 리허설, 1~2회)\n")
        lines.append(
            "출처: `docs/w13_collect.md` — 리허설 표 \"탐지(s)\" / \"차단(s)\" 열. "
            "장면당 1~2회로 통계 불가, **참고용**.\n"
        )
        lines.append("| 장면 | 탐지(s) | 차단(s) | 비고 |")
        lines.append("|---|---|---|---|")
        rehearsal = [
            ("arp_spoof",   "0.95",  "1.04", ""),
            ("dhcp_rogue",  "1.25",  "1.31", ""),
            ("syn_flood",   "2.83",  "2.94", ""),
            ("port_scan",   "0.90",  "1.09", ""),
            ("mac_flood",   "1.78",  "—",    "차단 불가(가짜 MAC)"),
            ("dhcp_starve", "1.94",  "—",    "차단 불가(가짜 MAC)"),
            ("port_scan_slow", "—", "—",     "탐지 없음(회피)"),
            ("mac_flood_slow", "—", "—",     "탐지 없음(규칙)/차단 불가(AI)"),
        ]
        for scen, det_t, blk_t, note in rehearsal:
            lines.append(f"| {scen} | {det_t} | {blk_t} | {note} |")

    lines.append("\n## 비고\n")
    lines.append("- `mac_flood`·`dhcp_starve` 계열: 가짜 MAC 사용으로 `sdn/policy.py`가 포트 미상 → 차단 불가.")
    lines.append("  규칙·AI 경보가 발생해도 SDN 차단으로 이어지지 않음 (P2·P4 과제).")
    lines.append("- `mac_flood_slow`·`dhcp_starve_slow`: AI 탐지 성공, 단 차단 불가(같은 이유).")
    lines.append("- 차단 성공 4개 장면(arp_spoof·dhcp_rogue·syn_flood·port_scan) 모두 탐지→차단 ≤ 0.2s.")
    return "\n".join(lines) + "\n"


def make_png(agg: dict, out_path: Path) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    scens, rule_meds, ai_meds, hyb_meds = [], [], [], []
    for scen in sorted(agg):
        rule_dt = agg[scen].get("rule", {}).get("det_times", [])
        ai_dt = agg[scen].get("ai", {}).get("det_times", [])
        hyb_dt = agg[scen].get("hybrid", {}).get("det_times", [])
        if not (rule_dt or ai_dt or hyb_dt):
            continue
        scens.append(scen)
        rule_meds.append(statistics.median(rule_dt) if rule_dt else 0.0)
        ai_meds.append(statistics.median(ai_dt) if ai_dt else 0.0)
        hyb_meds.append(statistics.median(hyb_dt) if hyb_dt else 0.0)
    if not scens:
        return
    n = len(scens)
    xs = list(range(n))
    w = 0.25
    fig, ax = plt.subplots(figsize=(max(8, n * 1.2), 5))
    for i, (vals, label, color) in enumerate([
        (rule_meds, "rule", "#4c8bbe"),
        (ai_meds, "ai", "#e37c3c"),
        (hyb_meds, "hybrid", "#6ab187"),
    ]):
        offset = (i - 1) * w
        ax.bar([x + offset for x in xs], vals, w, label=label, color=color, alpha=0.88)
    ax.set_xticks(xs)
    ax.set_xticklabels(scens, rotation=25, ha="right", fontsize=9)
    ax.set_ylabel("탐지 시간 중앙값 (s)")
    ax.set_title("시나리오별 탐지 시간 (w13, n=10/시나리오)")
    ax.legend()
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    fig.tight_layout()
    fig.savefig(out_path, dpi=120, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    p = argparse.ArgumentParser(description="대응 시간표 생성 (P5)")
    p.add_argument("run_dirs", nargs="*", help="실험 폴더들")
    p.add_argument("--out", default="eval/results/w15", help="출력 폴더")
    p.add_argument("--png", action="store_true", help="PNG 차트도 생성")
    p.add_argument("--week", default="w15")
    a = p.parse_args()

    dirs = [Path(d) for d in a.run_dirs]
    dirs = [d for d in dirs if (d / "labels.jsonl").exists()]
    if not dirs:
        sys.exit("labels.jsonl이 있는 실험 폴더가 없습니다.")

    results = []
    for d in dirs:
        r = compute_run(d)
        if r:
            results.append(r)

    if not results:
        sys.exit("유효한 실험이 없습니다.")

    agg, has_actions = aggregate(results)
    out_dir = Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    md = render_md(agg, has_actions, a.week)
    (out_dir / "response_time.md").write_text(md, encoding="utf-8")
    print(f"[response_time] {out_dir}/response_time.md ({len(md):,}B)")

    if a.png or True:
        png_path = out_dir / "response_time.png"
        make_png(agg, png_path)
        if png_path.exists():
            print(f"[response_time] {png_path} ({png_path.stat().st_size:,}B)")


if __name__ == "__main__":
    main()
