#!/usr/bin/env python3
"""LLM 모드 라이브 실측표 초안 (eval/results/w15/llm_live.md)

data/runs 의 실험 폴더를 읽어 docs/p1_llm_detect_request.md §4.5 의 표를 만든다.
읽기만 한다. 키·프롬프트·응답 본문은 다루지 않는다 (calls.jsonl 의 ok/error_type 개수만 셈).

    python3 eval/llm_live_table.py --since 20261221-1100 --out eval/results/w15/llm_live.md

판정 규칙 (요청서와 같음)
  탐지 시간 = 공격 시작 뒤 첫 맞은 경보 ts - labels.jsonl start_ts  (맞은 경보 = 같은 공격 유형)
  차단 시간 = 첫 block(ok=true) ts - start_ts
  fallback  = 경보에 evidence.llm_fallback 이 있으면 예. detector=rule 이고 fallback=예면 LLM 성공으로 세지 않음
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
from collections import Counter
from datetime import date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INFRA_MACS = {"00:00:00:00:00:fe", "00:00:00:00:00:fd"}   # 게이트웨이, DHCP 서버
ALERT_FILES = (("llm", "alerts_llm.jsonl"), ("rule", "alerts_rule.jsonl"), ("ai", "alerts_ai.jsonl"))


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows


def _f(x: float | None) -> str:
    return "-" if x is None else f"{x:.2f}"


def since_epoch(since: str) -> float | None:
    """--since 문자열(예: 20261226-154359, 20261221-1100) → 로컬 시각 epoch."""
    digits = "".join(c for c in since if c.isdigit())
    if len(digits) < 8:
        return None
    return datetime.strptime(digits[:14].ljust(14, "0"), "%Y%m%d%H%M%S").timestamp()


def row_for(run_dir: Path) -> dict:
    scenario = run_dir.name.split("-", 2)[-1]
    labels = load_jsonl(run_dir / "labels.jsonl")
    start = labels[0]["start_ts"] if labels else None
    attack = labels[0].get("attack") if labels else None
    mode, alerts = "-", []
    for name, fname in ALERT_FILES:
        if (run_dir / fname).exists():
            mode, alerts = name, load_jsonl(run_dir / fname)
            break
    in_attack = [a for a in alerts if start is None or a["ts"] >= start]
    early = [a for a in alerts if start is not None and a["ts"] < start]
    right = [a for a in in_attack if attack is None or a.get("attack") == attack]
    fallback = any((a.get("evidence") or {}).get("llm_fallback") for a in in_attack)
    blocks = [x for x in load_jsonl(run_dir / "actions.jsonl")
              if x.get("action") == "block" and x.get("ok")]
    blocks_after = [x for x in blocks if start is None or x["ts"] >= start]
    # 특징 파일이 비어 있으면 실시간 캡처가 패킷을 하나도 못 받은 것 (탐지 실패가 아니라 실험 실패)
    feat = run_dir / "features_1s.jsonl"
    capture_fail = feat.exists() and not feat.read_text(encoding="utf-8").strip()
    end = labels[0].get("end_ts") if labels else None
    unblocks = [x for x in load_jsonl(run_dir / "actions.jsonl")
                if x.get("action") == "unblock" and x.get("ok", True)
                and start is not None and x["ts"] >= start and (end is None or x["ts"] <= end)]
    ordered = sorted(in_attack, key=lambda a: a["ts"])
    notes = []
    if capture_fail:
        notes.append("캡처 실패(특징 0줄): 평가에서 제외")
    if ordered and attack is not None and ordered[0].get("attack") != attack:
        notes.append(f"첫 경보 유형이 {ordered[0].get('attack')}")
    if right and end is not None and min(a["ts"] for a in right) > end:
        notes.append("맞는 유형 경보는 공격 종료 뒤")
    if early:
        notes.append(f"공격 전 경보 {len(early)}건")
    if in_attack and not right and attack is not None:
        notes.append("경보 유형이 공격과 다름")
    if start is None and blocks:
        notes.append(f"정상 구간 block {len(blocks)}건")
    return {
        "scenario": scenario,
        "mode": mode,
        "detector": ",".join(sorted({a.get("detector", "?") for a in in_attack})) or "-",
        "fallback": ("예" if fallback else "아니오") if mode == "llm" else "-",
        "detect": None if not right or start is None else min(a["ts"] for a in right) - start,
        "block": None if not blocks_after or start is None else min(x["ts"] for x in blocks_after) - start,
        "block_ok": "예" if blocks_after else "아니오",
        "infra": "예" if any((x.get("target") or {}).get("mac") in INFRA_MACS for x in blocks) else "아니오",
        "unblocks": len(unblocks),
        "capture_fail": capture_fail,
        "notes": "; ".join(notes),
        "folder": f"data/runs/{run_dir.name}",
    }


def _calls(path: Path, since_ts: float | None) -> list[dict]:
    rows = load_jsonl(path)
    if since_ts is None:
        return rows
    return [r for r in rows if isinstance(r.get("ts"), (int, float)) and r["ts"] >= since_ts]


def models_used(path: Path, since_ts: float | None = None) -> str:
    c = Counter(r.get("model") for r in _calls(path, since_ts) if r.get("model"))
    return ", ".join(m for m, _ in c.most_common())


def calls_summary(path: Path, since_ts: float | None = None) -> tuple[int, int, Counter]:
    ok = bad = 0
    errs: Counter = Counter()
    for r in _calls(path, since_ts):
        if r.get("ok"):
            ok += 1
        else:
            bad += 1
            errs[r.get("error_type") or "?"] += 1
    return ok, bad, errs


def git_rev() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout.strip()
        br = subprocess.run(["git", "branch", "--show-current"], cwd=ROOT,
                            capture_output=True, text=True).stdout.strip()
        return f"{out} ({br or 'detached'})"
    except Exception:
        return "?"


def render(rows: list[dict], calls: tuple[int, int, Counter], model: str = "") -> str:
    ok, bad, errs = calls
    err_txt = ", ".join(f"{k} {v}" for k, v in errs.most_common(3)) or "-"
    llm_ok = [r for r in rows if r["mode"] == "llm" and r["detector"] == "llm" and r["fallback"] == "아니오"
              and r["detect"] is not None and not r["capture_fail"]]
    out = [
        "# LLM 모드 라이브 실측", "",
        f"- 날짜: {date.today().isoformat()}",
        f"- 코드: {git_rev()}",
        f"- 키 사용: {'예' if ok else '아니오'} (값은 적지 않음. calls.jsonl 의 ok=true 호출 {ok}건 기준)",
        f"- LLM_MODEL: {model or os.environ.get('LLM_MODEL') or '기록 없음'} (calls.jsonl 기준)",
        f"- 호출 성공 수 / 실패 수: {ok} / {bad} (실패 종류: {err_txt})",
        f"- LLM이 직접 판정해 탐지한 실험: {len(llm_ok)}건 (detector=llm 이고 fallback=아니오)", "",
        "| 시나리오 | 모드 | detector | fallback | 탐지(초) | 차단(초) | block ok | 공격 중 해제 | 인프라 차단 | 메모 | 실험 폴더 |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        out.append(f"| {r['scenario']} | {r['mode']} | {r['detector']} | {r['fallback']} | {_f(r['detect'])} | "
                   f"{_f(r['block'])} | {r['block_ok']} | {r['unblocks']} | {r['infra']} | {r['notes'] or '-'} | {r['folder']} |")
    out += ["", "판정 규칙", "- 탐지 시간 = 공격 시작 뒤 첫 맞은 경보 ts − labels.jsonl start_ts (같은 공격 유형의 경보)",
            "- 차단 시간 = 첫 block(ok=true) ts − start_ts",
            "- fallback = 경보에 evidence.llm_fallback 이 있으면 예",
            "- detector=rule 이고 fallback=예 이면 LLM 성공으로 세지 않음",
            "- 공격 중 해제 = 라벨의 공격 구간 안에서 성공한 unblock action 수",
            "- 호출 수·모델은 --since 이후의 calls.jsonl 기록만 셈", ""]
    if ok == 0:
        out.insert(len(out) - 1, "**성공한 LLM 호출이 0건입니다. 위 llm 모드 결과는 전부 규칙 대체이며, LLM 탐지는 미검증입니다.**")
    return "\n".join(out)


def main() -> None:
    p = argparse.ArgumentParser(description="LLM 모드 라이브 실측표")
    p.add_argument("--runs-dir", default=str(ROOT / "data" / "runs"))
    p.add_argument("--calls", default=str(ROOT / "data" / "llm_logs" / "calls.jsonl"))
    p.add_argument("--since", default="", help="이 이름(예: 20261221-1100) 이후의 실험 폴더만")
    p.add_argument("--scenarios", default="", help="쉼표로 구분한 시나리오만")
    p.add_argument("--out", default="", help="저장 경로 (없으면 화면에 출력)")
    a = p.parse_args()
    want = {s for s in a.scenarios.split(",") if s}
    dirs = [d for d in sorted(Path(a.runs_dir).glob("*")) if d.is_dir() and d.name >= a.since]
    rows = [row_for(d) for d in dirs if not want or d.name.split("-", 2)[-1] in want]
    since_ts = since_epoch(a.since)
    text = render(rows, calls_summary(Path(a.calls), since_ts), models_used(Path(a.calls), since_ts))
    if a.out:
        Path(a.out).write_text(text + "\n", encoding="utf-8")
        print(f"저장: {a.out} ({len(rows)}개 실험)")
    else:
        print(text)


if __name__ == "__main__":
    main()
