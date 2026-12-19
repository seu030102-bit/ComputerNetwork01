"""혼합(hybrid) 경보 생성 (P5, 13주차: 규칙·AI·혼합 3자 비교).

같은 실험 폴더의 규칙 경보(alerts_rule.jsonl)와 AI 경보(alerts_ai.jsonl)를 합쳐
혼합 탐지기의 경보 alerts_hybrid.jsonl 을 만듭니다(data-format 2.4 형식, detector="hybrid").
eval/evaluate.py·report.py가 이 파일을 읽어 규칙 / AI / 혼합을 같은 기준으로 비교합니다.

판정 방식(--mode):
  or  (기본) 규칙이나 AI 중 하나라도 경보를 내면 경보. 탐지율↑, 오탐은 둘의 합.
  and        규칙과 AI가 같은 공격을 WINDOW초 안에 둘 다 냈을 때만 경보. 오탐↓, 탐지 지연↑.
             공격자(MAC)가 같거나 한쪽이 미지정일 때만 짝지음.

규칙과 AI 경보 파일이 둘 다 있어야 혼합 경보를 만듭니다. 한쪽을 돌리지 않았으면 건너뛰고
이전 alerts_hybrid.jsonl 은 지웁니다(경보 0개인 빈 파일은 '돌렸음'으로 봄).

투표·가중치 같은 최종 판정 기준은 14주차 P3 작업이므로, 여기서는 비교 실험용
1차 기준(or/and)만 둡니다. 같은 (공격, 공격자)는 10초에 한 번만 냅니다(data-format 2.4).

    python3 eval/hybrid.py data/runs/<run_id> [...]          # --mode or
    python3 eval/hybrid.py --all --mode and
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import read, write  # noqa: E402

OUT = "alerts_hybrid.jsonl"
DEDUP = 10.0     # 같은 (공격, 공격자) 경보 묶는 시간(초) — data-format 2.4
WINDOW = 5.0     # and 모드: 규칙·AI가 "같이" 냈다고 보는 시간 차(초)


def _load(run_dir: Path, name: str) -> list:
    f = run_dir / name
    return list(read(f)) if f.exists() else []


def _key(a: dict) -> tuple:
    return a["attack"], (a.get("attacker") or {}).get("mac")


def _same_attacker(a: dict, b: dict) -> bool:
    """공격자가 같거나 한쪽이 미지정(MAC 없음)이면 같은 사건으로 볼 수 있음."""
    x, y = _key(a)[1], _key(b)[1]
    return not x or not y or x == y


def _as_hybrid(a: dict, n: int, mode: str, ts: float | None = None,
               partner: dict | None = None) -> dict:
    h = dict(a)
    h["ts"] = a["ts"] if ts is None else ts
    h["alert_id"] = f"hybrid-{n:06d}"
    h["detector"] = "hybrid"
    h["source"] = f"hybrid-{mode}:{a.get('detector', 'rule')}"
    ev = {"from": a.get("alert_id"), "detector": a.get("detector", "rule")}
    if partner is not None:
        ev["confirmed_by"] = partner.get("alert_id")
        # 공격자가 한쪽만 특정됐으면 특정된 쪽을 쓴다(규칙 우선)
        if not (h.get("attacker") or {}).get("mac") and (partner.get("attacker") or {}).get("mac"):
            h["attacker"] = partner["attacker"]
    h["evidence"] = ev
    return h


def combine(rule: list, ai: list, mode: str = "or",
            window: float = WINDOW, dedup: float = DEDUP) -> list:
    """규칙·AI 경보 목록 → 혼합 경보 목록(시각순)."""
    rule = sorted(rule, key=lambda a: a["ts"])
    ai = sorted(ai, key=lambda a: a["ts"])
    cands: list[tuple[float, dict, dict | None]] = []
    if mode == "or":
        cands = [(a["ts"], a, None) for a in rule + ai]
    elif mode == "and":
        for r in rule:
            for x in ai:
                if (x["attack"] == r["attack"] and abs(x["ts"] - r["ts"]) <= window
                        and _same_attacker(r, x)):
                    # 두 탐지기가 모두 낸 시점(늦은 쪽)이 혼합 판정 시각
                    cands.append((max(r["ts"], x["ts"]), r, x))
                    break
    else:
        raise ValueError(f"모르는 mode: {mode}")
    cands.sort(key=lambda c: c[0])

    out, last = [], {}
    for ts, a, partner in cands:
        h = _as_hybrid(a, len(out) + 1, mode, ts, partner)
        k = _key(h)     # 짝에서 공격자를 채운 뒤의 (공격, 공격자)
        if k in last and ts - last[k] < dedup:
            continue
        last[k] = ts
        out.append(h)
    return out


def run(run_dir: Path, mode: str = "or") -> int | None:
    """혼합 경보 파일을 만들고 경보 수를 돌려줌. 한쪽 탐지기 결과가 없으면 None."""
    mixed = _load(run_dir, "alerts.jsonl")
    rule_extra = [a for a in mixed if a.get("detector", "rule") == "rule"]
    ai_extra = [a for a in mixed if a.get("detector") == "ai"]
    missing = [name for name, found in (
        ("rule", (run_dir / "alerts_rule.jsonl").exists() or bool(rule_extra)),
        ("ai", (run_dir / "alerts_ai.jsonl").exists() or bool(ai_extra))) if not found]
    if missing:
        (run_dir / OUT).unlink(missing_ok=True)
        print(f"[hybrid] 건너뜀 {run_dir.name}: {', '.join(missing)} 경보 파일 없음",
              file=sys.stderr)
        return None
    rule = _load(run_dir, "alerts_rule.jsonl") + rule_extra
    ai = _load(run_dir, "alerts_ai.jsonl") + ai_extra
    hy = combine(rule, ai, mode)
    with open(run_dir / OUT, "w", encoding="utf-8") as fh:
        for h in hy:
            write(fh, h)
    return len(hy)


def main() -> None:
    p = argparse.ArgumentParser(description="규칙+AI → 혼합 경보 (P5)")
    p.add_argument("run_dirs", nargs="*")
    p.add_argument("--all", action="store_true", help="data/runs 전체")
    p.add_argument("--mode", choices=["or", "and"], default="or")
    a = p.parse_args()
    dirs = [Path(d) for d in a.run_dirs]
    if a.all:
        dirs += sorted(d for d in (ROOT / "data" / "runs").glob("*/") if (d / "meta.json").exists())
    if not dirs:
        p.error("실험 폴더를 주거나 --all 을 쓰세요")
    for d in dirs:
        n = run(d, a.mode)
        if n is not None:
            print(f"[hybrid:{a.mode}] {d.name}: 경보 {n}개 → {OUT}")


if __name__ == "__main__":
    main()
