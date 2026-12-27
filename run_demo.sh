#!/usr/bin/env bash
# 데모 실행기 (P1, 12주차)
#
# 공격 하나를 Mininet에서 재현하고, 캡처 -> 특징 추출 -> 규칙 탐지 ->
# (있으면) AI 추론 -> 성능 평가 -> 형식 검사까지 한 번에 잇는다.
#
# README 12주차 완료 기준: "ARP 스푸핑을 실행하면 대시보드에 경보가 뜨고
# 공격자가 차단됨". --live 는 실험 중에 capture/live.py(P2)가 특징과 규칙 경보를
# 바로 쓰고(대시보드가 읽음), --controller=remote 를 함께 주면 그 경보가 SDN
# 컨트롤러(P4) inbox로 가서 실험 중에 차단된다. --live 가 없으면 실험이 끝난 뒤
# 파일로 탐지하는 오프라인 흐름이고, 차단은 offline action 기록만 남긴다.
#
# 사용법:
#   sudo ./run_demo.sh [시나리오] [옵션]
#
# 옵션:
#   --controller=remote   OS-Ken(osken-manager sdn.l2_switch)을 자동으로 띄워 붙임
#   --live                 실험 중 실시간 캡처·규칙 판정 (+remote면 실시간 차단)
#   --no-model             AI 추론(model/infer.py) 생략
#   --ai                   실험 중 실시간 AI 판정(model/live_infer.py)도 함께 돌림 (--live 자동 포함).
#                          규칙이 놓치는 공격을 AI가 잡는 장면용. 모델 생성은 model/README.md 참고
#   --llm                  실험 중 LLM이 특징을 보고 탐지·차단·해제를 결정 (--live 자동 포함).
#                          호출 실패 시 규칙 탐지로 대체. --ai 와는 같이 쓰지 않음
#                          (.venv-model/bin/python 자동 사용; AI_PYTHON, AI_MODEL, AI_THRESHOLDS로 변경 가능)
#   --anomaly              정상 범위를 벗어난 '알 수 없는 이상'을 알림으로 남김 (model/anomaly.py, 차단 안 함, --live 자동 포함)
#   --clip                 경보마다 앞뒤 5초 패킷을 실험 폴더의 alert_pcaps/ 에 저장 (대시보드에서 내려받기)
#   --quiet                진행 메시지 생략, 마지막 요약만 출력
#
# 예:
#   sudo ./run_demo.sh arp_spoof
#   sudo ./run_demo.sh mixed_attack --controller=remote
#   sudo ./run_demo.sh arp_spoof --live --controller=remote   # 12주차 완료 기준 시연
#   sudo ./run_demo.sh mac_flood_slow --ai --controller=remote   # 15주차: 규칙은 놓치고 AI가 잡는 장면
#   sudo ./run_demo.sh arp_spoof_unblock --llm --controller=remote --no-model  # 공격 후 LLM 해제 확인

set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

SCENARIO="arp_spoof"
CONTROLLER="ovs"
RUN_MODEL=1
QUIET=0
LIVE=0
AI=0
LLM=0
CLIP=0
ANOMALY=0
AI_MODEL="${AI_MODEL:-model/rf_w15_ctx.joblib}"      # 15주차 확장 모델 (이전: rf_w14_seen)
AI_THRESHOLDS="${AI_THRESHOLDS:-model/thresholds_w15.json}"
if [ -x ".venv-model/bin/python" ]; then
  DEFAULT_AI_PYTHON=".venv-model/bin/python"
else
  DEFAULT_AI_PYTHON="python3"
fi
AI_PYTHON="${AI_PYTHON:-$DEFAULT_AI_PYTHON}"

for a in "$@"; do
  case "$a" in
    --controller=remote) CONTROLLER="remote" ;;
    --controller=ovs) CONTROLLER="ovs" ;;
    --no-model) RUN_MODEL=0 ;;
    --quiet) QUIET=1 ;;
    --live) LIVE=1 ;;
    --ai) AI=1; LIVE=1 ;;
    --llm) LLM=1; LIVE=1 ;;
    --clip) CLIP=1; LIVE=1 ;;
    --anomaly) ANOMALY=1; LIVE=1 ;;
    --*) echo "모르는 옵션: $a" >&2; exit 2 ;;
    *) SCENARIO="$a" ;;
  esac
done

log() { [ "$QUIET" -eq 1 ] || echo "$@"; }

if [ "$AI" -eq 1 ] && [ "$LLM" -eq 1 ]; then
  echo "--ai 와 --llm 은 같이 쓸 수 없습니다." >&2; exit 2
fi

if [ "$AI" -eq 1 ]; then
  if [ "$RUN_MODEL" -eq 0 ]; then
    echo "--ai 와 --no-model 은 같이 쓸 수 없습니다." >&2; exit 2
  fi
  if [ ! -f "$AI_MODEL" ]; then
    echo "AI 모델 없음: $AI_MODEL — model/README.md의 1.7.2 가상환경에서 먼저 만드세요." >&2; exit 1
  fi
  if ! command -v "$AI_PYTHON" >/dev/null 2>&1; then
    echo "AI Python 실행기를 찾을 수 없습니다: $AI_PYTHON" >&2; exit 1
  fi
  if ! AI_SKLEARN_VERSION="$("$AI_PYTHON" -c 'import sklearn; print(sklearn.__version__)' 2>/dev/null)"; then
    AI_SKLEARN_VERSION="(scikit-learn 없음)"
  fi
  if [ "$AI_SKLEARN_VERSION" != "1.7.2" ]; then
    echo "AI 모델 실행에는 scikit-learn 1.7.2가 필요합니다. $AI_PYTHON: $AI_SKLEARN_VERSION" >&2
    echo "model/README.md의 .venv-model을 만들거나 AI_PYTHON으로 올바른 실행기를 지정하세요." >&2
    exit 1
  fi
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "root 권한이 필요합니다: sudo ./run_demo.sh $SCENARIO" >&2
  exit 1
fi

export PYTHONPATH="$PWD"
# 컨트롤러·캡처·실험이 같은 토폴로지를 보도록 여기서 정한다
case "$SCENARIO" in multi_*) export LAB_TOPO=multi ;; large_*) export LAB_TOPO=large ;; *) export LAB_TOPO=single ;; esac

OSKEN_PID=""
LIVE_PID=""
AI_PID=""
ANOMALY_PID=""
# 로그는 /tmp 밖에 둠: run.py의 Mininet 정리(cleanup)가 /tmp/*.log 를 지움
LOG_DIR="$PWD/data/demo_logs"
mkdir -p "$LOG_DIR"
LIVE_LOG="$LOG_DIR/live.log"
OSKEN_LOG="$LOG_DIR/osken.log"
AI_LOG="$LOG_DIR/live_ai.log"
ANOMALY_LOG="$LOG_DIR/anomaly.log"
cleanup() {
  if [ -n "$ANOMALY_PID" ]; then
    kill "$ANOMALY_PID" 2>/dev/null || true
    wait "$ANOMALY_PID" 2>/dev/null || true
  fi
  if [ -n "$AI_PID" ]; then
    kill "$AI_PID" 2>/dev/null || true
    wait "$AI_PID" 2>/dev/null || true
  fi
  if [ -n "$LIVE_PID" ]; then
    kill "$LIVE_PID" 2>/dev/null || true
    wait "$LIVE_PID" 2>/dev/null || true
  fi
  if [ -n "$OSKEN_PID" ]; then
    kill "$OSKEN_PID" 2>/dev/null || true
    wait "$OSKEN_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

if [ "$CONTROLLER" = "remote" ]; then
  if ! command -v osken-manager >/dev/null 2>&1; then
    echo "osken-manager 없음. --controller=remote 는 OS-Ken 설치 후 쓰세요." >&2
    exit 1
  fi
  mkdir -p data/sdn
  # 지난 실행이 사용자에게 돌려준 파일은 fs.protected_regular 때문에 root가 다시 못 열므로 지우고 새로 만든다
  rm -f /tmp/run_demo_sdn_inbox.jsonl /tmp/run_demo_sdn_actions.jsonl
  : > /tmp/run_demo_sdn_inbox.jsonl
  : > /tmp/run_demo_sdn_actions.jsonl
  # 대시보드의 차단 해제 명령. sudo로 돌려도 대시보드를 켠 사용자가 쓸 수 있게 소유자를 돌려준다
  : > data/sdn/admin.jsonl
  [ -n "${SUDO_UID:-}" ] && chown "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" data/sdn/admin.jsonl
  log "[demo] OS-Ken 컨트롤러 시작 (sdn.l2_switch)"
  SDN_INBOX=/tmp/run_demo_sdn_inbox.jsonl \
  SDN_ACTIONS=/tmp/run_demo_sdn_actions.jsonl \
  SDN_ADMIN_INBOX="$PWD/data/sdn/admin.jsonl" \
    osken-manager sdn.l2_switch >$OSKEN_LOG 2>&1 &
  OSKEN_PID=$!
  sleep 2
  if ! kill -0 "$OSKEN_PID" 2>/dev/null; then
    echo "OS-Ken 시작 실패. 로그: $OSKEN_LOG" >&2
    exit 1
  fi
fi

if [ "$LIVE" -eq 1 ]; then
  # 이전 실험의 mon0이 남아 있으면 live.py가 거기에 붙으므로 먼저 지움
  ovs-vsctl --if-exists del-port s1 mon0 2>/dev/null || true
  ovs-vsctl --if-exists del-br smon 2>/dev/null || true
  if [ "$LLM" -eq 1 ]; then
    LIVE_ARGS=(--auto --llm)
  else
    LIVE_ARGS=(--auto --rules)
  fi
  # --actions: 이미 차단된 대상의 반복 경보를 live.py가 억제하도록 컨트롤러 기록 위치를 알려 줌
  [ "$CONTROLLER" = "remote" ] && LIVE_ARGS+=(--inbox /tmp/run_demo_sdn_inbox.jsonl \
    --actions /tmp/run_demo_sdn_actions.jsonl)
  [ "$CLIP" -eq 1 ] && LIVE_ARGS+=(--clip)
  log "[demo] 실시간 캡처 대기 시작 (capture/live.py, 로그: $LIVE_LOG)"
  LIVE_PY=python3
  if [ "$LLM" -eq 1 ]; then
    if [ -x "${LLM_PYTHON:-}" ]; then
      LIVE_PY="$LLM_PYTHON"
    elif [ -x "$HOME/.venvs/llm/bin/python" ]; then
      LIVE_PY="$HOME/.venvs/llm/bin/python"
    fi
  fi
  "$LIVE_PY" capture/live.py "${LIVE_ARGS[@]}" >"$LIVE_LOG" 2>&1 &
  LIVE_PID=$!
fi

if [ "$AI" -eq 1 ]; then
  # live.py가 쓰는 특징 파일을 따라 읽어 바로 판정 (규칙과 같은 inbox/actions를 써서 AI 경보도 차단으로 이어짐)
  AI_ARGS=(--auto --model "$AI_MODEL")
  [ -f "$AI_THRESHOLDS" ] && AI_ARGS+=(--thresholds "$AI_THRESHOLDS")
  [ "$CONTROLLER" = "remote" ] && AI_ARGS+=(--inbox /tmp/run_demo_sdn_inbox.jsonl \
    --actions /tmp/run_demo_sdn_actions.jsonl)
  log "[demo] 실시간 AI 판정 대기 시작 (model/live_infer.py, 모델: $AI_MODEL, 로그: $AI_LOG)"
  "$AI_PYTHON" model/live_infer.py "${AI_ARGS[@]}" >"$AI_LOG" 2>&1 &
  AI_PID=$!
fi

if [ "$ANOMALY" -eq 1 ]; then
  log "[demo] 처음 보는 공격 알림 대기 시작 (model/anomaly.py, 차단 안 함, 로그: $ANOMALY_LOG)"
  python3 model/anomaly.py live --auto >"$ANOMALY_LOG" 2>&1 &
  ANOMALY_PID=$!
fi

log "[demo] 1/7 실험 실행: $SCENARIO (controller=$CONTROLLER, live=$LIVE)"
if [ "$CONTROLLER" = "remote" ]; then
  python3 env/run.py "$SCENARIO" --controller remote
else
  python3 env/run.py "$SCENARIO"
fi
RUN_RC=$?
if [ "$RUN_RC" -ne 0 ]; then
  echo "[demo] 실험 실행 실패 (exit $RUN_RC)" >&2
  exit "$RUN_RC"
fi

RUN_DIR=$(ls -dt data/runs/*/ 2>/dev/null | head -1)
if [ -z "$RUN_DIR" ]; then
  echo "[demo] data/runs/ 에 결과 폴더가 없습니다." >&2
  exit 1
fi
RUN_DIR="${RUN_DIR%/}"
log "[demo] 실험 폴더: $RUN_DIR"

if [ "$LIVE" -eq 1 ]; then
  # live.py는 mon0이 사라지면 남은 창을 내보내고 스스로 끝남
  LIVE_WAIT=150
  [ "$LLM" -eq 1 ] && LIVE_WAIT=900
  # Cursor 에이전트 호출은 더 길어서 live 종료를 더 기다린다
  if [ "$LLM" -eq 1 ] && { [ "${LLM_PROVIDER:-}" = "cursor" ] || [ -n "${CURSOR_API_KEY:-}" ]; }; then
    LIVE_WAIT=1800
  fi
  for _ in $(seq 1 "$LIVE_WAIT"); do
    kill -0 "$LIVE_PID" 2>/dev/null || break
    sleep 0.1
  done
  kill "$LIVE_PID" 2>/dev/null || true
  wait "$LIVE_PID"
  LIVE_RC=$?
  LIVE_PID=""
  [ "$QUIET" -eq 1 ] || cat "$LIVE_LOG"
  LIVE_ALERTS="$RUN_DIR/alerts_rule.jsonl"
  [ "$LLM" -eq 1 ] && LIVE_ALERTS="$RUN_DIR/alerts_llm.jsonl"
  if [ "$LIVE_RC" -ne 0 ] || [ ! -f "$LIVE_ALERTS" ]; then
    echo "[demo] 실시간 캡처 실패 (exit $LIVE_RC). 로그: $LIVE_LOG" >&2
    exit 1
  fi
  if [ "$LLM" -eq 1 ]; then
    log "[demo] 2/7, 3/7 특징 추출·LLM 탐지는 실험 중에 끝남 (live)"
  else
    log "[demo] 2/7, 3/7 특징 추출·규칙 탐지는 실험 중에 끝남 (live)"
  fi
  if [ "$AI" -eq 1 ]; then
    for _ in $(seq 1 150); do
      kill -0 "$AI_PID" 2>/dev/null || break
      sleep 0.1
    done
    kill "$AI_PID" 2>/dev/null || true
    wait "$AI_PID"
    AI_RC=$?
    AI_PID=""
    [ "$QUIET" -eq 1 ] || cat "$AI_LOG"
    if [ "$AI_RC" -ne 0 ] || [ ! -f "$RUN_DIR/alerts_ai.jsonl" ]; then
      echo "[demo] 실시간 AI 판정 실패 (exit $AI_RC). 로그: $AI_LOG" >&2
      exit 1
    fi
  fi
  if [ "$ANOMALY" -eq 1 ]; then
    # 실험이 끝나면 보류 중인 이상(3초)까지 보고 스스로 끝난다
    for _ in $(seq 1 80); do
      kill -0 "$ANOMALY_PID" 2>/dev/null || break
      sleep 0.1
    done
    kill "$ANOMALY_PID" 2>/dev/null || true
    wait "$ANOMALY_PID" || echo "[demo] 경고: 이상 알림 프로그램 오류. 로그: $ANOMALY_LOG" >&2
    ANOMALY_PID=""
    [ "$QUIET" -eq 1 ] || cat "$ANOMALY_LOG"
  fi
else
  log "[demo] 2/7 특징 추출"
  python3 capture/extract.py "$RUN_DIR" || { echo "[demo] 특징 추출 실패" >&2; exit 1; }

  log "[demo] 3/7 규칙 탐지"
  python3 rules/detect.py "$RUN_DIR" || { echo "[demo] 규칙 탐지 실패" >&2; exit 1; }
fi

if [ "$AI" -eq 1 ]; then
  # 실험 중 live_infer가 alerts_ai.jsonl을 이미 썼으므로, 기본 모델로 다시 돌려 덮어쓰지 않음
  log "[demo] 4/7 AI 판정은 실험 중에 끝남 (live_infer, 모델 $(basename "$AI_MODEL"))"
elif [ "$RUN_MODEL" -eq 1 ] && [ -f model/rf.joblib ] && [ -f model/infer.py ]; then
  log "[demo] 4/7 AI 추론"
  python3 model/infer.py "$RUN_DIR" || log "[demo] AI 추론 건너뜀(오류, 계속 진행)"
else
  log "[demo] 4/7 AI 추론 건너뜀(모델 없음 또는 --no-model)"
fi

log "[demo] 5/7 SDN 차단 action 기록"
if [ "$LIVE" -eq 1 ]; then
  # 실시간 모드는 컨트롤러가 실제로 남긴 기록만 사용 (offline action을 섞지 않음)
  if [ "$CONTROLLER" = "remote" ] && [ -s /tmp/run_demo_sdn_actions.jsonl ]; then
    cp /tmp/run_demo_sdn_actions.jsonl "$RUN_DIR/actions.jsonl"
  elif [ "$CONTROLLER" = "remote" ]; then
    echo "[demo] 경고: 실험 중 SDN 차단 기록이 없음. 로그: $OSKEN_LOG" >&2
  fi
elif [ -f sdn/apply_alerts.py ]; then
  # 실험 종료 후라 스위치는 보통 끊김 → offline action으로 평가 파이프라인 완결
  # (실험 중 라이브 drop은 sdn/README.md 절차)
  python3 sdn/apply_alerts.py "$RUN_DIR" --offline || log "[demo] SDN action 기록 실패(계속)"
  if [ "$CONTROLLER" = "remote" ]; then
    python3 sdn/apply_alerts.py "$RUN_DIR" \
      --inbox /tmp/run_demo_sdn_inbox.jsonl --wait 0.3 2>/dev/null || true
  fi
else
  log "[demo] 5/7 SDN 건너뜀(sdn/apply_alerts.py 없음)"
fi

log "[demo] 6/7 성능 평가"
if [ -f eval/report.py ]; then
  python3 eval/report.py "$RUN_DIR" --week demo 2>/dev/null || python3 eval/evaluate.py "$RUN_DIR"
else
  python3 eval/evaluate.py "$RUN_DIR"
fi

log "[demo] 7/7 형식 검사"
python3 common/records.py check "$RUN_DIR"
CHECK_RC=$?

echo
echo "[demo] 완료: $RUN_DIR"
for f in alerts_rule.jsonl alerts_ai.jsonl alerts_llm.jsonl actions.jsonl; do
  if [ -f "$RUN_DIR/$f" ]; then
    N=$(wc -l < "$RUN_DIR/$f")
    echo "[demo]   $f: ${N}줄"
  fi
done
echo "[demo] 대시보드로 보려면: ~/.venvs/dash/bin/streamlit run dashboard/app.py  ($RUN_DIR 선택)"
echo "[demo] 라이브 drop 검증: sdn/README.md 참고"

exit "$CHECK_RC"
