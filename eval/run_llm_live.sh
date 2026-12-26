#!/usr/bin/env bash
# LLM 모드 라이브 실측을 한 번에 돌리고 표(eval/results/w15/llm_live.md)까지 만든다.
# 요청서: docs/p1_llm_detect_request.md §4.2~4.5
#
#   export LLM_PROVIDER=gemini GEMINI_API_KEY=...   # 또는 ~/.gemini_key (anthropic·cursor 도 가능). 값은 화면·로그에 찍지 않음
#   bash eval/run_llm_live.sh           # LLM 7개 + 규칙 6개 (장면당 약 1~2분)
#   REPEAT_ARP=3 bash eval/run_llm_live.sh   # arp_spoof 를 LLM 모드로 3회
#   bash eval/run_llm_live.sh --dry-run      # 실행할 명령만 보기
#
# 키가 없으면 전부 규칙 대체로 끝나며, 표에 "LLM 탐지 미검증"이 적힙니다.
# 정상 트래픽 전용 시나리오(normal)는 저장소에 없습니다. 대신 모든 실험의 공격 전 10초(정상 트래픽만)에
# 난 경보가 표의 "공격 전 경보"로 남습니다.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export PYTHONPATH="$PWD"
export LLM_MAX_CALLS="${LLM_MAX_CALLS:-300}"
DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1
REPEAT_ARP="${REPEAT_ARP:-1}"

RUN=(./run_demo.sh)
[ "$(id -u)" -eq 0 ] || RUN=(sudo -E ./run_demo.sh)

if [ -z "${ANTHROPIC_API_KEY:-}${GEMINI_API_KEY:-}${CURSOR_API_KEY:-}" ] && [ ! -s "$HOME/.anthropic_key" ] \
   && [ ! -s "$HOME/.gemini_key" ] && [ ! -s "$HOME/.cursor_key" ]; then
  echo "경고: API 키가 없습니다. 실험은 돌지만 LLM 대신 규칙 대체로 끝납니다 (LLM 탐지 미검증)." >&2
fi

SINCE="$(date +%Y%m%d-%H%M%S)"
echo "시작 기준: $SINCE   LLM_MAX_CALLS=$LLM_MAX_CALLS   LLM_MODEL=${LLM_MODEL:-기본값}"

run() {
  echo; echo "== ${RUN[*]} $*"
  [ "$DRY" -eq 1 ] && return 0
  "${RUN[@]}" "$@" || echo "!! 실패: $*  (live.log 끝부분: data/demo_logs/live.log)" >&2
}

for i in $(seq 1 "$REPEAT_ARP"); do run arp_spoof --llm --controller=remote --no-model; done
for s in mac_flood dhcp_starve dhcp_rogue port_scan syn_flood dhcp_starve_slow; do
  run "$s" --llm --controller=remote --no-model
done
for s in arp_spoof mac_flood dhcp_starve dhcp_rogue port_scan syn_flood; do
  run "$s" --live --controller=remote --no-model
done

echo
if [ "$DRY" -eq 1 ]; then echo "(dry-run) 표는 만들지 않았습니다."; exit 0; fi
python3 eval/llm_live_table.py --since "$SINCE" --out eval/results/w15/llm_live.md
echo "표: eval/results/w15/llm_live.md  (키·토큰은 들어 있지 않습니다. 올리기 전에 한 번 훑어보세요)"
