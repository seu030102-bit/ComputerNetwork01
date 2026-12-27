#!/usr/bin/env bash
# 정상 트래픽만 흘리며 규칙, AI, 이상 알림, 컨트롤러를 모두 켠 상태의 오탐과 부하를 잰다 (보고서 4.3절, 4.7절)
#
#   sudo bash eval/run_normal_live.sh [10분 단위 반복 횟수=6]
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
N="${1:-6}"
RUNS=()
for i in $(seq 1 "$N"); do
  LOAD=$(mktemp /tmp/load-XXXX.jsonl)
  python3 eval/load_sample.py --out "$LOAD" --duration 610 & SAMPLER=$!
  if bash run_demo.sh normal_10min --ai --anomaly --controller=remote --quiet >/tmp/normal_run.log 2>&1; then
    d=$(ls -dt data/runs/*-normal_10min/ | head -1); d="${d%/}"; RUNS+=("$d")
    kill "$SAMPLER" 2>/dev/null; wait "$SAMPLER" 2>/dev/null
    mv "$LOAD" "$d/load.ndjson"
    c() { [ -f "$d/$1" ] && wc -l <"$d/$1" || echo 0; }
    echo "[$i/$N] $d 규칙 경보 $(c alerts_rule.jsonl), AI 경보 $(c alerts_ai.jsonl), 이상 알림 $(c notices.jsonl), 차단 $(grep -c '"block"' "$d/actions.jsonl" 2>/dev/null || true)"
  else
    kill "$SAMPLER" 2>/dev/null; echo "[$i/$N] 실패" >&2; tail -5 /tmp/normal_run.log >&2
  fi
done
cat "${RUNS[@]/%//load.ndjson}" >/tmp/load_all.ndjson && python3 eval/load_sample.py --report /tmp/load_all.ndjson
