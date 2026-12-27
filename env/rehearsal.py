"""데모 리허설 (P1, 14주차).

발표에서 보여 줄 장면을 순서대로 실제 실행하고, 장면마다 "기대한 일이 일어났는지"를
판정해 표로 남깁니다. 각 장면은 run_demo.sh --live --controller=remote 를 그대로 부릅니다
(실험 중 실시간 캡처 → 규칙 경보 → SDN 차단).

    python3 env/rehearsal.py --list              # 장면만 보기 (root 불필요)
    sudo python3 env/rehearsal.py                # 발표용 장면
    sudo python3 env/rehearsal.py --set all      # 기본 공격과 느린 MAC/포트 스캔
    sudo python3 env/rehearsal.py --repeat 3     # 같은 묶음을 3번 (흔들리는 장면 찾기)
    python3 -m venv .venv-model
    .venv-model/bin/python -m pip install -r model/requirements-demo.txt
    PYTHON=.venv-model/bin/python bash model/build_demo_model.sh
    sudo python3 env/rehearsal.py --set slow --repeat 5  # 느린 공격 5종 + AI 대조 장면
    sudo python3 env/rehearsal.py --set followup --repeat 5  # 앞서 실패한 AI·SYN 장면 재시험

판정
  block  : 공격 시작 뒤 경보가 나고, 차단(ok=true)이 설치되어야 통과
  evade  : 규칙이 놓치는 것을 보여 주는 장면. 경보가 없어야 "대본대로"
  quiet  : 정상 대조. run_demo.sh --ai로 돌리고, 아무것도 차단하지 않아야 통과 (경보 수는 메모에 남김)
  ai     : run_demo.sh --ai. 규칙은 경보가 없고, 실시간 AI 경보가 나고, 차단(ok=true)이 설치되어야 통과
결과: data/demo_logs/rehearsal-<시각>.md
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import read  # noqa: E402

# (시나리오, 기대, 발표에서 하는 말)
SETS: dict[str, list[tuple[str, str, str]]] = {
    "show": [
        ("arp_spoof", "block", "게이트웨이 사칭을 탐지하고 공격자 포트를 차단"),
        ("dhcp_rogue", "block", "가짜 DHCP 서버를 탐지하고 차단"),
        ("syn_flood", "block", "SYN flood를 탐지하고 차단"),
        ("port_scan_slow", "block", "느린 스캔의 누적 탐지와 차단"),
    ],
    "ai": [
        ("dhcp_starve_slow", "ai", "느린 DHCP 고갈은 규칙이 놓침 → 실시간 AI가 탐지하고 공격자 포트를 차단"),
    ],
    "followup": [
        ("dhcp_starve_slow", "ai", "모델 준비 후 저속 DHCP 고갈 AI 탐지·차단 재시험"),
        ("syn_flood_slow", "block", "5초 저속 SYN 규칙 탐지·차단 재시험"),
    ],
    "alternate": [
        ("arp_spoof_h5", "block", "두 번째 공격자 호스트 h5에서 ARP 스푸핑 탐지·차단"),
        ("dhcp_starve_h5", "block", "두 번째 공격자 호스트 h5에서 DHCP 고갈 탐지·차단"),
    ],
    "web": [
        ("dns_spoof", "block", "DNS 서버를 사칭한 위조 응답을 탐지하고 차단"),
        ("dns_spoof_slow", "block", "5초에 한 번 보내는 위조 응답도 탐지하고 차단"),
        ("http_flood", "block", "HTTP 요청 폭주를 SYN flood와 구분해 탐지하고 차단"),
        ("http_flood_slow", "block", "초당 4개 저속 HTTP 플러드 탐지와 차단"),
    ],
    "multi": [
        ("multi_arp_spoof", "block", "다른 스위치의 피해자를 노린 ARP 스푸핑을 공격자 쪽 스위치에서 차단"),
        ("multi_two_arp", "block", "두 스위치의 공격자 2명이 동시에 ARP 스푸핑"),
        ("multi_two_flood", "block", "공격자 2명이 동시에 MAC 플러딩 → 두 포트 모두 차단"),
        ("multi_syn_dhcp", "block", "SYN flood와 DHCP 고갈을 동시에"),
        ("multi_dns_http", "block", "DNS 스푸핑과 HTTP 플러드를 동시에"),
        ("multi_dhcp_join_6", "quiet", "정상 기기 6대 동시 접속 → 막지 않아야 함"),
    ],
    "large": [
        ("large_normal_5min", "quiet", "스위치 10대·정상 PC 43대에서 5분 동안 정상 트래픽만 → 막지 않아야 함"),
        ("large_arp_spoof", "block", "큰 망에서 ARP 스푸핑"),
        ("large_mac_flood", "block", "큰 망에서 MAC 플러딩 (포트 차단)"),
        ("large_dhcp_starve", "block", "큰 망에서 DHCP 고갈 (포트 차단)"),
        ("large_dhcp_rogue", "block", "큰 망에서 가짜 DHCP"),
        ("large_port_scan", "block", "큰 망에서 포트 스캔"),
        ("large_syn_flood", "block", "큰 망에서 SYN flood"),
        ("large_two_arp", "block", "큰 망에서 공격자 2명이 동시에 ARP 스푸핑"),
    ],
    "join": [
        ("dhcp_join_3", "quiet", "정상 기기 3대가 한 포트에서 동시에 DHCP 접속 → 막지 않아야 함"),
        ("dhcp_join_6", "quiet", "정상 기기 6대 동시 접속 → 막지 않아야 함"),
        ("dhcp_join_10", "quiet", "정상 기기 10대 동시 접속 → 막지 않아야 함"),
    ],
    "slow": [
        ("arp_spoof_slow", "block", "저속 ARP 스푸핑의 누적 탐지와 차단"),
        ("mac_flood_slow", "block", "저속 MAC 플러딩의 5초 창 탐지와 차단"),
        ("dhcp_starve_slow", "ai", "저속 DHCP 고갈은 규칙이 놓치고 로컬 AI가 탐지"),
        ("dhcp_rogue_slow", "block", "저속 가짜 DHCP의 탐지와 차단"),
        ("port_scan_slow", "block", "저속 포트 스캔의 누적 탐지와 차단"),
        ("syn_flood_slow", "block", "저속 SYN flood의 5초 창 탐지와 차단"),
    ],
    "mixed": [
        ("mixed_attack", "block", "정상 웹 접속 사이에 섞은 저속 포트 스캔 (AI가 배우지 않은 회피)"),
        ("mixed_syn_flood", "block", "정상 트래픽에 섞은 SYN flood"),
        ("mixed_arp_spoof", "block", "정상 트래픽에 섞은 ARP 스푸핑"),
    ],
    "all": [
        ("arp_spoof", "block", "ARP 스푸핑"),
        ("mac_flood", "block", "MAC 플러딩 (포트 차단)"),
        ("dhcp_starve", "block", "DHCP 고갈 (포트 차단)"),
        ("dhcp_rogue", "block", "가짜 DHCP"),
        ("port_scan", "block", "포트 스캔"),
        ("syn_flood", "block", "SYN flood"),
        ("port_scan_slow", "block", "느린 포트 스캔의 누적 탐지와 차단"),
        ("mac_flood_slow", "block", "느린 MAC 플러딩의 5초 창 탐지와 차단"),
    ],
}

RUN_LINE = re.compile(r"^\[demo\] 완료: (\S+)", re.M)


@dataclass
class Result:
    scenario: str
    expect: str
    ok: bool
    alerts: int
    detect_s: float | None
    block_s: float | None
    note: str
    run_dir: str


def judge(scenario: str, expect: str, labels: list[dict], alerts: list[dict],
          actions: list[dict], run_dir: str = "",
          rule_alerts: list[dict] | None = None) -> Result:
    """기록만 보고 장면 판정. 시간은 공격 시작(label.start_ts) 기준 초.

    expect="ai" 장면은 alerts가 AI 경보이고, rule_alerts(규칙 경보)는 비어 있어야 한다."""
    if expect == "quiet":       # 정상 대조: 공격이 없어 label도 없다. 아무것도 막지 않으면 통과
        n = sum(a.get("action") == "block" and bool(a.get("ok")) for a in actions)
        seen = len(alerts) + len(rule_alerts or [])
        note = "; ".join(([f"정상 포트·호스트 차단 {n}건"] if n else [])
                         + ([f"경보 {seen}건(차단 없음)"] if seen and not n else [])) or "-"
        return Result(scenario, expect, n == 0, seen, None, None, note, run_dir)
    if not labels:
        return Result(scenario, expect, False, len(alerts), None, None,
                      "label 없음", run_dir)
    if len(labels) > 1:
        return _judge_many(scenario, expect, labels, alerts, actions, run_dir)
    start = labels[0]["start_ts"]
    attacker = (labels[0].get("attacker") or {})
    during = sorted(a["ts"] for a in alerts if a["ts"] >= start)
    early = len(alerts) - len(during)
    rule = rule_alerts or []
    rule_during = [a for a in rule if a["ts"] >= start]
    early += len(rule) - len(rule_during)
    # 정상 호스트를 막았다면 시연 실패: MAC이 있으면 MAC, 없으면 포트로 비교
    blocks = [a for a in actions if a.get("action") == "block" and a.get("ok")]
    wrong = [b for b in blocks if not _same_target(b.get("target") or {}, attacker)]
    right = sorted(b["ts"] for b in blocks if b not in wrong and b["ts"] >= start)
    detect = during[0] - start if during else None
    block = right[0] - start if right else None

    problems = []
    if early:
        problems.append(f"공격 전 경보 {early}개")
    if wrong:
        problems.append(f"공격자가 아닌 대상 차단 {len(wrong)}건")
    if expect == "block":
        if detect is None:
            problems.append("경보 없음")
        if block is None:
            problems.append("차단 없음")
    elif expect == "ai":
        if rule_during:
            problems.append(f"규칙이 탐지함 {len(rule_during)}건 (AI 장면 대본 수정 필요)")
        if detect is None:
            problems.append("AI 경보 없음")
        if block is None:
            problems.append("차단 없음")
    elif during:
        problems.append("놓칠 것으로 본 공격이 탐지됨 (대본 수정 필요)")
    return Result(scenario, expect, not problems, len(alerts), detect, block,
                  ", ".join(problems) or "-", run_dir)


def _judge_many(scenario: str, expect: str, labels: list[dict], alerts: list[dict],
                actions: list[dict], run_dir: str) -> Result:
    """동시 공격: 공격자마다 종류가 맞는 경보와 차단이 모두 있어야 통과. 시간은 가장 늦은 값."""
    blocks = [a for a in actions if a.get("action") == "block" and a.get("ok")]
    problems, detects, stops = [], [], []
    for lab in labels:
        atk, t0 = lab["attacker"], lab["start_ts"]
        who = f"{lab['attack']}({atk.get('sw')}:{atk.get('port')})"
        seen = [a["ts"] - t0 for a in alerts if a["attack"] == lab["attack"] and a["ts"] >= t0
                and (not (a.get("attacker") or {}).get("mac")
                     or a["attacker"]["mac"].lower() == atk["mac"].lower())]
        cut = [b["ts"] - t0 for b in blocks
               if b["ts"] >= t0 and _same_target(b.get("target") or {}, atk)]
        if seen:
            detects.append(min(seen))
        else:
            problems.append(f"{who} 경보 없음")
        if cut:
            stops.append(min(cut))
        else:
            problems.append(f"{who} 차단 없음")
    wrong = [b for b in blocks if not any(_same_target(b.get("target") or {}, lab["attacker"])
                                          for lab in labels)]
    if wrong:
        problems.append(f"공격자가 아닌 대상 차단 {len(wrong)}건")
    early = sum(a["ts"] < min(lab["start_ts"] for lab in labels) for a in alerts)
    if early:
        problems.append(f"공격 전 경보 {early}개")
    return Result(scenario, expect, not problems, len(alerts),
                  max(detects) if len(detects) == len(labels) else None,
                  max(stops) if len(stops) == len(labels) else None,
                  ", ".join(problems) or "-", run_dir)


def with_postcheck(res: Result, meta: dict) -> Result:
    """스위치 여러 대 실험은 공격 뒤 정상 호스트끼리의 통신까지 확인한다."""
    m = re.search(r"postcheck=(\d+)/(\d+)", meta.get("notes") or "")
    if not m:
        return res
    ok = m[1] == m[2]
    note = f"정상 통신 {m[1]}/{m[2]}"
    return replace(res, ok=res.ok and ok, note=note if res.note == "-" else f"{res.note}, {note}")


def _same_target(target: dict, attacker: dict) -> bool:
    if target.get("sw") and attacker.get("sw") and target["sw"] != attacker["sw"]:
        return False
    if target.get("mac"):
        return target["mac"].lower() == str(attacker.get("mac", "")).lower()
    return target.get("port") is not None and target.get("port") == attacker.get("port")


def _records(path: Path) -> list[dict]:
    return list(read(path)) if path.exists() else []


def run_scene(scenario: str, expect: str) -> Result:
    ai = expect in ("ai", "quiet")   # AI 장면: 실험 중 실시간 AI(live_infer)도 함께
    cmd = [str(ROOT / "run_demo.sh"), scenario, "--live", "--controller=remote",
           "--ai" if ai else "--no-model", "--quiet"]
    r = subprocess.run(["bash", *cmd], cwd=ROOT, capture_output=True, text=True)
    m = RUN_LINE.search(r.stdout)
    if r.returncode != 0 or not m:
        tail = (r.stderr or r.stdout).strip().splitlines()[-1:] or ["출력 없음"]
        return Result(scenario, expect, False, 0, None, None,
                      f"run_demo.sh 실패(exit {r.returncode}): {tail[0][:120]}", "")
    d = ROOT / m.group(1)
    rule = _records(d / "alerts_rule.jsonl")
    meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    if ai:
        res = judge(scenario, expect, _records(d / "labels.jsonl"),
                    _records(d / "alerts_ai.jsonl"), _records(d / "actions.jsonl"),
                    m.group(1), rule_alerts=rule)
    else:
        res = judge(scenario, expect, _records(d / "labels.jsonl"), rule,
                    _records(d / "actions.jsonl"), m.group(1))
    return with_postcheck(res, meta)


def to_markdown(results: list[Result]) -> str:
    def sec(v: float | None) -> str:
        return "-" if v is None else f"{v:.2f}"

    lines = ["| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |",
             "|---|---|---|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r.scenario} | {r.expect} | {'통과' if r.ok else '실패'} | {r.alerts} "
                     f"| {sec(r.detect_s)} | {sec(r.block_s)} | {r.note} | {r.run_dir} |")
    passed = sum(r.ok for r in results)
    lines += ["", f"통과 {passed} / {len(results)}"]
    return "\n".join(lines) + "\n"


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="데모 리허설 (P1, 14주차)")
    p.add_argument("--set", choices=sorted(SETS), default="show")
    p.add_argument("--repeat", type=int, default=1)
    p.add_argument("--only", default="", help="묶음에서 이 장면만 (쉼표로 구분). 중단된 측정을 이어서 할 때")
    p.add_argument("--list", action="store_true", help="장면 목록만 출력")
    a = p.parse_args()

    only = {x for x in a.only.split(",") if x}
    scenes = [s for s in SETS[a.set] if not only or s[0] in only]
    if only - {s[0] for s in scenes}:
        sys.exit(f"{a.set} 묶음에 없는 장면: {sorted(only - {s[0] for s in scenes})}")
    if a.list:
        for i, (name, expect, line) in enumerate(scenes, 1):
            print(f"{i}. {name} ({expect}) — {line}")
        return 0
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        sys.exit("root 권한이 필요합니다: sudo python3 env/rehearsal.py")

    results: list[Result] = []
    for n in range(1, a.repeat + 1):
        for name, expect, line in scenes:
            print(f"\n[rehearsal] ({n}/{a.repeat}) {name} — {line}", flush=True)
            res = run_scene(name, expect)
            results.append(res)
            print(f"[rehearsal] {'통과' if res.ok else '실패'}: {res.note}", flush=True)

    text = to_markdown(results)
    out = ROOT / "data" / "demo_logs" / f"rehearsal-{datetime.now():%Y%m%d-%H%M%S}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(f"# 데모 리허설 ({a.set} × {a.repeat})\n\n{text}", encoding="utf-8")
    print("\n" + text + f"저장: {out}")
    return 0 if all(r.ok for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
