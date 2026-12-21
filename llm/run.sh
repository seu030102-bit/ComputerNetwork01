#!/usr/bin/env bash
# LLM 분석가 한 번에 실행: 환경 준비 → 테스트 → 샘플 경보 7건을 Claude로 분석 → 결과 문서 갱신.
#
# 해야 할 일은 키를 넣는 것뿐이다. 둘 중 하나:
#   1) 키 파일:  echo '<키>' > ~/.anthropic_key && chmod 600 ~/.anthropic_key
#   2) 환경 변수: export ANTHROPIC_API_KEY=<키>
# 그다음:  bash llm/run.sh
# 키는 저장소에 올리거나 채팅·로그에 붙이지 말 것(이 스크립트도 출력하지 않는다).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

KEYFILE="${ANTHROPIC_API_KEY_FILE:-$HOME/.anthropic_key}"
CURSOR_KEYFILE="${CURSOR_API_KEY_FILE:-$HOME/.cursor_key}"
GEMINI_KEYFILE="${GEMINI_API_KEY_FILE:-$HOME/.gemini_key}"
if [ -z "${ANTHROPIC_API_KEY:-}" ] && [ ! -s "$KEYFILE" ] \
   && [ -z "${GEMINI_API_KEY:-}" ] && [ -z "${GOOGLE_API_KEY:-}" ] && [ ! -s "$GEMINI_KEYFILE" ] \
   && [ -z "${CURSOR_API_KEY:-}" ] && [ ! -s "$CURSOR_KEYFILE" ]; then
  echo "API 키가 없습니다. 아래 중 하나를 하고 다시 실행하세요." >&2
  echo "  1) echo '<키>' > $KEYFILE && chmod 600 $KEYFILE" >&2
  echo "  2) export ANTHROPIC_API_KEY=<키>" >&2
  echo "  3) echo '<키>' > $GEMINI_KEYFILE && chmod 600 $GEMINI_KEYFILE && export LLM_PROVIDER=gemini" >&2
  echo "  4) export CURSOR_API_KEY=<키> && export LLM_PROVIDER=cursor" >&2
  exit 1
fi

VENV="${LLM_VENV:-$HOME/.venvs/llm}"
[ -x "$VENV/bin/python" ] || { echo "[run] 가상환경 만드는 중: $VENV"; python3 -m venv "$VENV"; }
"$VENV/bin/python" -c "import anthropic" 2>/dev/null || { echo "[run] anthropic 설치 중"; "$VENV/bin/pip" install -q anthropic; }
if [ -n "${CURSOR_API_KEY:-}" ] || [ -s "$CURSOR_KEYFILE" ]; then
  "$VENV/bin/python" -c "import cursor_sdk" 2>/dev/null || { echo "[run] cursor-sdk 설치 중"; "$VENV/bin/pip" install -q cursor-sdk; }
fi

echo "[run] 단위 테스트 (API 안 부름)"
"$VENV/bin/python" -m unittest tests.test_llm_analyst 2>&1 | tail -3

echo "[run] 샘플 경보 분석 (Claude API 호출)"
START=$(date +%s)
"$VENV/bin/python" llm/analyst.py --alerts llm/samples.jsonl --out eval/results/w14/llm_demo.md
echo "[run] 걸린 시간 $(( $(date +%s) - START ))초"
echo "[run] 결과: eval/results/w14/llm_demo.md  (맨 위 '작성: LLM n건' 확인)"
echo "[run] 다음: 내용에서 입력에 없는 사실이 없는지 눈으로 확인한 뒤 커밋하세요."
