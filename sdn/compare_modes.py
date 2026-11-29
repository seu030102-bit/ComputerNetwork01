"""사후 차단(block) vs ★사전 차단(pre_drop) 비교 요약 (14주차).

실험 폴더의 actions.jsonl / alerts_*.jsonl 을 읽어 횟수·최초 시각을 표로 출력합니다.

사용법:
  python3 sdn/compare_modes.py data/runs/<run_id>
  python3 sdn/compare_modes.py data/runs/<run_id> --out eval/results/compare.md
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import read  # noqa: E402


def load_actions(run_dir: Path) -> list[dict]:
    p = run_dir / "actions.jsonl"
    return list(read(p)) if p.exists() else []


def load_alerts(run_dir: Path) -> list[dict]:
    out = []
    for name in ("alerts_rule.jsonl", "alerts_ai.jsonl", "alerts.jsonl"):
        f = run_dir / name
        if f.exists():
            out.extend(read(f))
    out.sort(key=lambda a: a.get("ts", 0))
    return out


def summarize(run_dir: Path) -> dict:
    acts = load_actions(run_dir)
    alerts = load_alerts(run_dir)
    blocks = [a for a in acts if a.get("action") == "block"]
    pres = [a for a in acts if a.get("action") == "pre_drop"]
    unblocks = [a for a in acts if a.get("action") == "unblock"]
    first_alert = min((a["ts"] for a in alerts), default=None)
    first_block = min((a["ts"] for a in blocks), default=None)
    first_pre = min((a["ts"] for a in pres), default=None)

    def lag(a, b):
        if a is None or b is None:
            return None
        return b - a

    return {
        "run": run_dir.name,
        "n_alerts": len(alerts),
        "n_block": len(blocks),
        "n_pre_drop": len(pres),
        "n_unblock": len(unblocks),
        "first_alert_ts": first_alert,
        "first_block_ts": first_block,
        "first_pre_drop_ts": first_pre,
        "alert_to_block_s": lag(first_alert, first_block),
        # 사전 차단은 경보 없이 막으므로, 첫 pre_drop이 첫 alert보다 빠르면 음수
        "alert_to_pre_drop_s": lag(first_alert, first_pre),
    }


def render_md(s: dict) -> str:
    def fmt(v):
        if v is None:
            return "-"
        if isinstance(v, float):
            return f"{v:.3f}"
        return str(v)

    lines = [
        f"# 사후 vs 사전 차단 비교 — `{s['run']}`",
        "",
        "| 항목 | 값 |",
        "|---|---|",
        f"| 경보 수 | {s['n_alerts']} |",
        f"| 사후 block | {s['n_block']} |",
        f"| 사전 pre_drop | {s['n_pre_drop']} |",
        f"| 해제 unblock | {s['n_unblock']} |",
        f"| 경보→첫 block (초) | {fmt(s['alert_to_block_s'])} |",
        f"| 경보→첫 pre_drop (초) | {fmt(s['alert_to_pre_drop_s'])} |",
        "",
        "## 해석",
        "",
        "- **사후(block)**: 탐지 경보 후에야 drop. `경보→block`이 대응 시간에 가깝습니다.",
        "- **사전(pre_drop)**: 대응표와 안 맞는 ARP를 경보 전에 버림. "
        "`경보→pre_drop`이 음수면 사전 차단이 경보보다 먼저입니다.",
        "- 잘못 막힌 호스트는 `python3 sdn/recover.py --mac ...` 로 해제합니다.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("run_dir", type=Path)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    if not args.run_dir.is_dir():
        print(f"없음: {args.run_dir}", file=sys.stderr)
        return 1
    s = summarize(args.run_dir)
    md = render_md(s)
    print(md)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
        print(f"[compare] wrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
