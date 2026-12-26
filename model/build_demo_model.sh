#!/usr/bin/env bash
# 데모용 최종 AI 모델 만들기 (14주차 최종 기준과 같은 모델·임계치)
#
#   PYTHON=.venv-model/bin/python bash model/build_demo_model.sh
#
# Ubuntu 기본 apt의 scikit-learn은 1.7.2보다 오래될 수 있다. 고정 버전 가상환경은
# model/README.md를 참고한다. 모델 산출물은 gitignore 대상이다.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export PYTHONPATH="$PWD"
PYTHON="${PYTHON:-python3}"

if ! SKLEARN_VERSION="$("$PYTHON" -c 'import sklearn; print(sklearn.__version__)' 2>/dev/null)"; then
    SKLEARN_VERSION="(설치 안 됨)"
fi
if [[ "$SKLEARN_VERSION" != "1.7.2" ]]; then
    cat >&2 <<EOF
scikit-learn 1.7.2가 필요하지만 현재 $PYTHON 에서는 $SKLEARN_VERSION 입니다.
Ubuntu 시스템 패키지 대신 프로젝트 가상환경을 만들고 아래처럼 다시 실행하세요:
  python3 -m venv .venv-model
  .venv-model/bin/python -m pip install -r model/requirements-demo.txt
  PYTHON=.venv-model/bin/python bash model/build_demo_model.sh
EOF
    exit 2
fi

[ -d data/w13_runs ] || tar xzf datasets/w13_lab.tar.gz
CHECK="$(mktemp)"
RESULTS="model/results/w14_seen.md"
RESULTS_BACKUP=""
RESULTS_EXISTED=0
if [[ -f "$RESULTS" ]]; then
    RESULTS_BACKUP="$(mktemp)"
    cp "$RESULTS" "$RESULTS_BACKUP"
    RESULTS_EXISTED=1
fi
cleanup() {
    if [[ "$RESULTS_EXISTED" == "1" ]]; then
        cp "$RESULTS_BACKUP" "$RESULTS"
    else
        rm -f "$RESULTS"
    fi
    rm -f "$CHECK"
    if [[ -n "$RESULTS_BACKUP" ]]; then rm -f "$RESULTS_BACKUP"; fi
}
trap cleanup EXIT

"$PYTHON" model/tune.py --runs-dir data/w13_runs --evasive-train --tag w14_seen --out "$CHECK" >/dev/null

"$PYTHON" - "$CHECK" <<'PY'
import json, sys
new = json.load(open(sys.argv[1], encoding="utf-8"))["per_attack"]
ref = json.load(open("model/thresholds.json", encoding="utf-8"))["per_attack"]
if new != ref:
    sys.exit(f"임계치가 저장소 값과 다릅니다 (환경 차이 가능): {new} != {ref}")
print("임계치 일치:", ref)
PY
echo "완료: model/rf_w14_seen.joblib"
