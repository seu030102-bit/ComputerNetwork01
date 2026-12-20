#!/usr/bin/env bash
# 데모용 최종 AI 모델 만들기 (14주차 최종 기준과 같은 모델·임계치)
#
#   bash model/build_demo_model.sh
#
# 13주차 실험망 데이터(datasets/w13_lab.tar.gz)로 회피 공격까지 학습한 model/rf_w14_seen.joblib 을 만들고,
# 다시 고른 공격별 임계치가 저장소의 model/thresholds.json 과 같은지 확인한다.
# 만든 모델은 run_demo.sh --ai 가 쓴다. (rf*.joblib 은 .gitignore 라 저장소에 올라가지 않음)
# scikit-learn 은 팀 표준 1.7.2 로 맞춘다 (model/README.md "환경").
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export PYTHONPATH="$PWD"

python3 - <<'PY'
import sys
import sklearn
if sklearn.__version__ != "1.7.2":
    sys.exit(f"scikit-learn {sklearn.__version__} — 팀 표준은 1.7.2 입니다 (sudo apt install python3-sklearn).")
PY

[ -d data/w13_runs ] || tar xzf datasets/w13_lab.tar.gz
CHECK="$(mktemp)"
python3 model/tune.py --runs-dir data/w13_runs --evasive-train --tag w14_seen --out "$CHECK" >/dev/null
# tune.py 가 덮어쓴 결과표는 저장소 버전으로 되돌림 (이 스크립트는 모델 파일만 만든다)
git checkout -- model/results/w14_seen.md 2>/dev/null || true

python3 - "$CHECK" <<'PY'
import json, sys
new = json.load(open(sys.argv[1]))["per_attack"]
ref = json.load(open("model/thresholds.json"))["per_attack"]
if new != ref:
    sys.exit(f"임계치가 저장소 값과 다릅니다 (환경 차이 가능): {new} != {ref}")
print("임계치 일치:", ref)
PY
echo "완료: model/rf_w14_seen.joblib"
