#!/usr/bin/env bash
# 차단을 끈 경우와 켠 경우의 피해 비교 (보고서 4.5절)
#
#   sudo bash eval/run_impact.sh [반복 횟수=5] [시나리오 ...]
#
# 두 경우 모두 같은 컨트롤러와 규칙 탐지를 쓰고, 차단 설치만 다르다(SDN_ENFORCE).
# 순서 효과를 줄이려고 반복마다 켬/끔 순서를 바꾼다.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
N="${1:-5}"; shift || true
SCENES=("$@"); [ "${#SCENES[@]}" -eq 0 ] && SCENES=(arp_spoof dhcp_rogue dhcp_starve http_flood)
RUNS=()
FIRST="${ROUND:-1}"      # 나눠 돌릴 때 몇 회차부터인지 (켬/끔 순서가 이어지게)
for i in $(seq "$FIRST" $((FIRST + N - 1))); do
  for s in "${SCENES[@]}"; do
    [ $((i % 2)) -eq 1 ] && ORDER="0 1" || ORDER="1 0"
    for e in $ORDER; do
      if LAB_IMPACT=1 SDN_ENFORCE=$e bash run_demo.sh "$s" --live --controller=remote --no-model --quiet >/tmp/impact_run.log 2>&1; then
        d=$(ls -dt data/runs/*/ | head -1); RUNS+=("${d%/}")
        echo "[$i/$N] $s 차단=$e ${d%/}"
      else
        echo "[$i/$N] $s 차단=$e 실패" >&2; tail -3 /tmp/impact_run.log >&2
      fi
    done
  done
done
PYTHONPATH="$PWD" python3 eval/impact.py "${RUNS[@]}" --json
