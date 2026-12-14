"""LLM 호출 비용·지연 집계 (P5).

data/llm_logs/calls.jsonl을 읽어 호출 수·성공률·오류별 수·지연 통계·토큰 수를 계산하고
eval/results/w15/llm_cost.md에 마크다운 표로 저장합니다.

llm/pricing.json(모델별 단가)이 있으면 비용도 계산합니다.
단가가 null이거나 파일이 없으면 토큰 수만 표시합니다.

사용:
    python3 eval/llm_cost.py                              # 기본 경로
    python3 eval/llm_cost.py --log data/llm_logs/calls.jsonl --out eval/results/w15/llm_cost.md
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_DEFAULT_LOG = ROOT / "data" / "llm_logs" / "calls.jsonl"
_DEFAULT_PRICING = ROOT / "llm" / "pricing.json"
_DEFAULT_OUT = ROOT / "eval" / "results" / "w15" / "llm_cost.md"


def load_calls(log_file: Path) -> list[dict]:
    """calls.jsonl 읽기."""
    if not log_file.exists():
        return []
    lines = log_file.read_text(encoding="utf-8").splitlines()
    return [json.loads(l) for l in lines if l.strip()]


def compute_stats(calls: list[dict]) -> dict:
    """호출 수, 성공률, 오류별 수, 지연 통계, 평균 토큰."""
    n = len(calls)
    if n == 0:
        return {}
    ok_calls = [c for c in calls if c.get("ok")]
    fail_calls = [c for c in calls if not c.get("ok")]
    errors: dict[str, int] = {}
    for c in fail_calls:
        t = c.get("error_type") or "unknown"
        errors[t] = errors.get(t, 0) + 1
    lat = sorted(c["latency_ms"] for c in ok_calls
                 if isinstance(c.get("latency_ms"), (int, float)))
    in_tok = [c["input_tokens"] for c in ok_calls
              if isinstance(c.get("input_tokens"), int)]
    out_tok = [c["output_tokens"] for c in ok_calls
               if isinstance(c.get("output_tokens"), int)]
    models = {c.get("model") for c in calls if c.get("model")}

    def _p95(vals: list) -> float | None:
        if not vals:
            return None
        idx = max(0, int(len(vals) * 0.95) - 1)
        return vals[idx]

    return {
        "n_calls": n,
        "n_ok": len(ok_calls),
        "n_fail": len(fail_calls),
        "success_rate": len(ok_calls) / n if n else 0.0,
        "errors": errors,
        "latency_median": statistics.median(lat) if lat else None,
        "latency_p95": _p95(lat),
        "latency_max": max(lat) if lat else None,
        "avg_input_tokens": sum(in_tok) / len(in_tok) if in_tok else None,
        "avg_output_tokens": sum(out_tok) / len(out_tok) if out_tok else None,
        "total_input_tokens": sum(in_tok),
        "total_output_tokens": sum(out_tok),
        "models": sorted(models),
    }


def load_pricing(pricing_file: Path) -> dict:
    """pricing.json 읽기. 없으면 {}."""
    if not pricing_file.exists():
        return {}
    return json.loads(pricing_file.read_text(encoding="utf-8"))


def compute_cost(stats: dict, pricing: dict, model: str) -> dict | None:
    """모델 단가로 비용 계산. 단가 null이거나 모델 없으면 None."""
    models_data = pricing.get("models", {})
    p = models_data.get(model)
    if not p:
        return None
    in_rate = p.get("input_per_1m")
    out_rate = p.get("output_per_1m")
    if in_rate is None or out_rate is None:
        return None
    in_cost = stats["total_input_tokens"] / 1_000_000 * in_rate
    out_cost = stats["total_output_tokens"] / 1_000_000 * out_rate
    return {
        "input_cost": round(in_cost, 6),
        "output_cost": round(out_cost, 6),
        "total_cost": round(in_cost + out_cost, 6),
        "currency": p.get("currency", "USD"),
    }


def render_md(stats: dict, pricing: dict, log_file: Path) -> str:
    """마크다운 보고서 생성."""
    lines = ["# LLM 호출 비용·지연 보고서", "",
             f"로그 파일: `{log_file}`", ""]
    if not stats:
        lines += ["> ⚠ 로그가 없습니다. `data/llm_logs/calls.jsonl`에 실제 호출 로그가 필요합니다.", ""]
        return "\n".join(lines)

    n = stats["n_calls"]
    ok = stats["n_ok"]
    lines += [
        "## 호출 요약",
        "",
        f"| 항목 | 값 |",
        f"|---|---|",
        f"| 총 호출 수 | {n} |",
        f"| 성공 | {ok} ({stats['success_rate']:.0%}) |",
        f"| 실패 | {stats['n_fail']} |",
        f"| 모델 | {', '.join(stats['models']) or '-'} |",
        "",
    ]
    if stats["errors"]:
        lines += ["## 오류 종류", "", "| 오류 | 건수 |", "|---|---|"]
        for et, cnt in sorted(stats["errors"].items()):
            lines.append(f"| {et} | {cnt} |")
        lines.append("")

    def _fmt(v):
        return f"{v:.1f}" if v is not None else "—"

    lines += [
        "## 지연 (성공 호출 기준, ms)",
        "",
        "| 중앙값 | 95백분위 | 최대 |",
        "|---|---|---|",
        f"| {_fmt(stats['latency_median'])} | {_fmt(stats['latency_p95'])} | {_fmt(stats['latency_max'])} |",
        "",
        "## 토큰 수 (성공 호출 기준)",
        "",
        "| 항목 | 평균 | 합계 |",
        "|---|---|---|",
        f"| 입력 | {_fmt(stats['avg_input_tokens'])} | {stats['total_input_tokens']} |",
        f"| 출력 | {_fmt(stats['avg_output_tokens'])} | {stats['total_output_tokens']} |",
        "",
    ]

    # 비용 (모델별)
    cost_rows = []
    for model in stats["models"]:
        cost = compute_cost(stats, pricing, model)
        if cost:
            cost_rows.append((model, cost))
    if cost_rows:
        lines += ["## 비용 (USD)", "", "| 모델 | 입력 | 출력 | 합계 |", "|---|---|---|---|"]
        for model, c in cost_rows:
            lines.append(f"| {model} | ${c['input_cost']:.6f} | ${c['output_cost']:.6f} | ${c['total_cost']:.6f} |")
        lines.append("")
    else:
        lines += [
            "## 비용",
            "",
            "> 단가 미확인 — `llm/pricing.json`의 해당 모델 단가를 Anthropic 공식 가격 페이지에서 확인 후 채울 것.",
            "",
        ]
    return "\n".join(lines)


def main() -> None:
    p = argparse.ArgumentParser(description="LLM 호출 비용·지연 집계 (P5)")
    p.add_argument("--log", default=str(_DEFAULT_LOG), help="calls.jsonl 경로")
    p.add_argument("--pricing", default=str(_DEFAULT_PRICING), help="pricing.json 경로")
    p.add_argument("--out", default=str(_DEFAULT_OUT), help="출력 마크다운 경로")
    a = p.parse_args()

    log_file = Path(a.log)
    calls = load_calls(log_file)
    if not calls:
        print("실제 호출 로그 필요 — data/llm_logs/calls.jsonl 가 없거나 비어 있습니다.",
              file=sys.stderr)
        return
    stats = compute_stats(calls)
    pricing = load_pricing(Path(a.pricing))
    md = render_md(stats, pricing, log_file)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    print(f"[llm_cost] {len(calls)}건 → {out}")


if __name__ == "__main__":
    main()
