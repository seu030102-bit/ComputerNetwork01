# model/ — AI 모델 (P3)

규칙과 **같은 특징**(`feat_host`)을 입력받아 공격을 판정하고, **같은 경보 형식**
(`alerts_ai.jsonl`, data-format 2.4)을 출력합니다. 그래서 `eval/`로 규칙 vs AI를
바로 비교할 수 있습니다.

## 사용

**환경: 팀 표준(scikit-learn 1.7.2, numpy 2.3.5)으로 실행하세요.** 이 문서의 숫자는
Ubuntu 26.04의 Python 3.14 환경으로 만든 값입니다. Ubuntu 24.04 등에서 apt scikit-learn이
1.7.2가 아니면 아래 가상환경으로 모델을 만드세요. 시스템 패키지를 덮어쓰지 않습니다.
랜덤포레스트는 시드를 고정해도 scikit-learn·numpy 버전이 다르면 다른 나무가 만들어져서, 탐지 결론은
같아도 오탐 수나 Kitsune 결과가 달라집니다(2026-12-10 확인: pip 최신판 1.9.1에서는 13주차 A 조건 틀린
경보 72개, 팀 표준에서는 36개).

SHAP 경보 근거(13주차)는 선택입니다. `shap`은 apt에 없으므로, 시스템 패키지를 그대로 쓰는 가상환경에
shap만 더합니다(scikit-learn·numpy 버전은 바뀌지 않음). shap이 없으면 경보 근거가 특징값 상위로
대신 나오고, 탐지 결과는 같습니다.

```bash
python3 -m venv .venv-model
.venv-model/bin/python -m pip install -r model/requirements-demo.txt
PYTHON=.venv-model/bin/python bash model/build_demo_model.sh

# 선택: SHAP 경보 근거를 추가할 때만 설치
python3 -m venv --system-site-packages ~/.venvs/shap && ~/.venvs/shap/bin/pip install shap   # 선택
tar xzf datasets/w11_lab.tar.gz                        # 11주차 실험망 데이터 → data/runs/
tar xzf datasets/w13_lab.tar.gz                        # 13주차 반복 데이터 → data/w13_runs/

# 13주차: 반복 데이터로 학습·평가, 규칙 vs AI 시나리오별 비교 (아래 "13주차" 절)
python3 model/train.py --all --runs-dir data/w13_runs --test-last 3 --tag w13
python3 model/train.py --all --runs-dir data/w13_runs --test-last 3 \
    --test-run _slow --test-run mixed_ --tag w13_unseen
python3 model/compare.py --metrics model/metrics_w13_unseen.json --model model/rf_w13_unseen.joblib \
    --runs-dir data/w13_runs --out model/results/w13_compare_unseen.md

# 11주차 데이터 (기본: 실험 단위 분할, 경계 창·흔적 없는 공격 창 제외)
python3 model/train.py --all --exclude-run kitsune --tag lab     # 실험망만
python3 model/train.py --all --test-run kitsune --tag lab2kit    # 실험망 학습 → Kitsune 평가
python3 model/train.py --all --tag labkit                        # 실험망+Kitsune 학습

# 추론 → alerts_ai.jsonl, 비교
python3 model/infer.py data/runs/<run_id> --model model/rf_lab.joblib --threshold 0.5
python3 eval/evaluate.py data/runs/<run_id> ...
```

`--tag` 없이 돌리면 `model/rf.joblib`, `model/metrics.json`에 저장합니다(`infer.py` 기본값).
산출물(`rf*.joblib`, `metrics*.json`)은 재생성되므로 저장소에 올리지 않습니다(`.gitignore`).

### train.py 옵션

| 옵션 | 뜻 |
|---|---|
| `--split run` (기본) | 시나리오마다 마지막 실험을 test로. 같은 실험의 인접 창이 train/test에 섞이면 점수가 부풀려짐 |
| `--test-last N` | `--split run`에서 시나리오마다 마지막 N개 실험을 test로 (기본 1, 13주차는 3) |
| `--runs-dir DIR` | `--all`이 볼 폴더 (기본 `data/runs`, 13주차는 `data/w13_runs`) |
| `--split random` | 예전 방식(행 단위 랜덤 분할). 비교용 |
| `--test-run TEXT` | 실험 이름이나 출처(`lab`/`kitsune`)에 TEXT가 있으면 test로 |
| `--exclude-run TEXT` | 같은 조건으로 아예 뺌 |
| `--keep-ambiguous` | 경계 창(공격과 조금만 겹친 창)도 넣음 |
| `--keep-no-evidence` | 흔적 없는 공격 창도 넣음 |
| `--tag NAME` | 결과를 `rf_NAME.joblib`, `metrics_NAME.json`으로 저장 |

test에 실험망과 Kitsune가 함께 있으면 출처별 성능표도 따로 출력하고, 시나리오가 여럿이면
시나리오별 탐지(공격 행)·오탐(정상 행)도 출력합니다(`metrics_*.json`의 `by_scenario`).

## 15주차: 배포 모델 `rf_w15_ctx.joblib` (확장 특징, 부록 Q)

14주차 모델(`rf_w14_seen.joblib`)은 그대로 두고, 같은 13주차 데이터와 같은 분할로 특징만 늘린 모델을 배포한다
(`run_demo.sh`, `eval/real_replay.py`의 기본값). 판정 기준은 14주차와 같다(규칙 OR AI, 공격별 임계치 모두 0.95).

- **더한 특징** (`dataset.FEATURES_CTX`): 실패한 SYN(`syn_fail` = SYN − 받은 SYN-ACK), 같은 호스트의 최근 60초 합
  7개(`ctx_*`: SYN, 실패한 SYN, 받은 RST, DHCP 요청, 요청 없는 ARP 응답, DHCP 제안, 목적지 포트 수),
  등록된 DHCP 서버인지(`legit_dhcp`). 개수 특징은 log(1+x)로 바꾼다. 60초 합은 1초·5초 창 하나에 드러나지 않는 느린 공격을 위한 것이다.
- **정상 기기 DHCP 접속을 정상으로 더 배움:** 13주차 데이터에는 접속하는 정상 기기가 없어, 새 기기가 DISCOVER를 3번 보내면
  DHCP 고갈로 봤다. 정상 기기 동시 접속 실험과 정상 10분 실험의 앞쪽 14회(`extra_normal_w15.txt`)를 학습에만 더했다.
- **공격이 끝난 직후 60초의 공격자 창은 학습에서 뺀다.** 라벨은 '정상'인데 60초 합에 공격이 남아 있어,
  넣으면 "60초 합이 크면 정상"을 배운다.
- **등록된 기기를 가짜 MAC 공격자로 보지 않는다** (`infer.SPOOFED_MAC_ATTACKS`): MAC 플러딩·DHCP 고갈은 가짜 MAC을
  만드는 공격이라, 등록된 기기의 MAC에 이 판정이 나면 버린다. 실제 트래픽에서 정상 PC의 DHCP 요청 1번을 DHCP 고갈로 본 경보가 이것으로 사라졌다.
  등록되지 않은 MAC에도, 그 MAC이 최근 60초 안에 처음 나타났고 60초 안에 처음 나타난 MAC이 3개 이상일 때만 판정한다(`NEW_MAC_SEC`, `NEW_MAC_MIN`).
  새 캡처 CTU-18에서 몇 시간째 있던 휴대폰 2대의 주소 재요청을 DHCP 고갈로 본 경보 2건이 이것으로 사라졌다. 대신 실시간 느린 DHCP 고갈의 AI 탐지가 3.5초 안팎으로 늦어졌다(차단 시각 8.6초는 같다, 부록 Q).

| 평가 (학습·임계치 선택에 안 쓴 45회, 현재 규칙) | w14 (이전 배포) | **w15 (배포)** |
|---|---:|---:|
| 회피 공격까지 학습, 규칙 OR AI | 42/42, 틀린 경보 0 | **42/42, 틀린 경보 0** |
| 회피 공격을 학습하지 않음, 규칙 OR AI | 36/42, 틀린 경보 10 | **36/42, 틀린 경보 0** |
| 회피 공격을 학습하지 않음, AI만 (0.5) | 35/42, 11 | 36/42, 0 |

학습하지 않은 회피 공격에서 틀린 경보 10건은 모두 정상 DHCP 서버를 가짜 DHCP로 본 것이었고, `legit_dhcp`로 0이 됐다.
놓친 6회는 그대로다: 느린 포트 스캔 3회(수집 당시 도구가 62초에 SYN 2개만 보냄, 평가 불가)와 정상 트래픽에 섞은 스캔 3회.
섞은 스캔은 규칙의 60초 포트 누적이 잡는데, 13주차 기록에는 그 계산에 필요한 포트 번호(`dst_port_values`)가 없어
표에는 놓침으로 남는다. 실시간 재시험은 부록 Q에 있다.

```bash
bash model/build_demo_model.sh     # rf_w14_seen과 rf_w15_ctx를 다시 만들고 임계치가 저장소 값과 같은지 확인
mapfile -t EXTRA < model/extra_normal_w15.txt
python3 model/tune.py --runs-dir data/w13_runs --evasive-train --features ctx --extra-normal "${EXTRA[@]}" \
    --tag w15_ctx --out model/thresholds_w15.json                  # results/w15_ctx.md
python3 model/tune.py --runs-dir data/w13_runs --features ctx --extra-normal "${EXTRA[@]}" \
    --tag w15_ctx_unseen --out model/thresholds_w15_unseen.json    # 회피 공격 안 배움, results/w15_ctx_unseen.md (부록 R)
```

`results/w15_ctx*.md`의 '규칙' 줄은 `data/w13_runs`에 저장된 12월 초 규칙 경보다. 위 표의 '현재 규칙'은 같은 특징에
지금의 `rules/detect.py`를 다시 돌린 값이다(부록 Q 3절).

## 14주차: 혼합 판정 기준과 임계치 (`tune.py`, `thresholds.json`)

### 최종 판정 기준

**규칙 경보 + 공격 종류별 임계치(모두 0.95)를 넘은 AI 경보를 OR로 합친다.**
AI 모델은 13주차 반복 데이터로 회피 공격까지 학습한 `rf_w14_seen.joblib`입니다.

가중 투표로 보면: 규칙 1표(규칙은 13주차 데이터 전체에서 오탐 0), AI는 그 공격 확률이 종류별 기준 이상일 때
1표, 1표 이상이면 경보. P5의 혼합 코드(`eval/hybrid.py --mode or`)를 그대로 쓰고, AI 쪽에만
`--thresholds model/thresholds.json`을 줍니다.

```bash
python3 model/tune.py --runs-dir data/w13_runs --evasive-train --tag w14_seen \
    --out model/thresholds.json --check-runs data/runs/2017*          # 고르기 + 평가표
python3 model/infer.py data/w13_runs/<run_id> --model model/rf_w14_seen.joblib --thresholds model/thresholds.json
python3 eval/hybrid.py data/w13_runs/<run_id> --mode or                # P5: 규칙 + AI → 혼합
# 실시간
sudo PYTHONPATH=$PWD .venv-model/bin/python model/live_infer.py --auto --model model/rf_w14_seen.joblib \
    --thresholds model/thresholds.json
```

### 고르는 법 (평가용 실험은 안 씀)

13주차 데이터를 시나리오마다 시각순으로 **앞 (n-5)회 학습 / 다음 2회 검증 / 마지막 3회 평가**로
나눕니다(평가 3회는 13주차 표의 test와 같음). 공격 종류마다 0.50~0.95(0.05 간격)를 검증 실험에 돌려
"그 종류를 **하나도 덜 잡지 않는** 값 중 그 종류로 낸 **틀린 경보가 가장 적은** 값(같으면 높은 값)"을
고릅니다. 결과는 6종 모두 0.95입니다(`results/w14_seen.md`의 검증표).

### 평가 (임계치 고르기에 안 쓴 실험 45개, `results/w14_seen.md`)

| 탐지기 | 탐지 | 회피 공격 탐지 | 틀린 경보 (정상 구간) | 평균 탐지 시간(s) |
|---|---|---|---|---|
| 규칙 | 30/42 | 12/24 | 0 (0) | 2.27 |
| AI (0.5) | 42/42 | 24/24 | 31 (16) | 3.34 |
| AI (조정) | 42/42 | 24/24 | 0 (0) | 3.86 |
| OR (0.5) | 42/42 | 24/24 | 31 (16) | 3.34 |
| **OR (조정) = 최종 기준** | **42/42** | **24/24** | **0 (0)** | 3.51 |
| AND (0.5) | 30/42 | 12/24 | 0 (0) | 2.54 |

- **임계치 조정만으로 틀린 경보 31 → 0, 탐지는 그대로 42/42.** 0.5에서 생기던 정상 구간 오탐 16개
  (정상 호스트의 ARP 요청 창 등)와 공격 중 오분류 15개가 모두 0.95 아래였습니다.
- **AND는 쓰지 않습니다.** 오탐은 0이지만 규칙이 못 잡는 느린 MAC 플러딩·DHCP 고갈·포트 스캔에서는
  짝이 될 규칙 경보가 없어 AI 탐지까지 버려집니다(30/42). P5 14주차 NOTES의 결론과 같습니다.
- 평균 탐지 시간은 탐지기마다 잡은 공격이 달라 바로 비교할 수 없습니다(최종 기준에는 규칙이 못 잡는
  느린 공격의 시간이 들어 있음). 같은 탐지기에서 임계치를 0.5 → 0.95로 올리면 OR 기준 약 0.2초 늦어집니다.
- **바깥 확인 (Kitsune 3개, 고르기에 안 씀)**: 최종 기준의 틀린 경보 0. 실제 망 정상 51분에서 AI 경보 0개
  (11주차 모델의 mac_flood 오탐 18개가 없음). OS 탐지 프로브는 여전히 못 잡음(1/2, 규칙과 같음).

### 이 기준의 한계

- **같은 설정의 회피 공격을 다시 만난 경우**입니다. 모델은 회피 공격 8종의 1~5회째를 보고 8~10회째를
  평가했으므로, 처음 보는 회피 공격에 대한 근거는 회피를 학습하지 않은 조건입니다
  (`results/w14_unseen.md`: OR 조정 36/42, 틀린 경보 10 — 전부 정상 DHCP 서버를 dhcp_rogue로 본 것).
- **여유가 크지 않습니다.** 검증에서 arp_spoof 틀린 경보는 임계치 0.90에서 12개, 0.95에서 0개였습니다.
  데이터나 라이브러리 버전이 바뀌면 다시 골라야 합니다(`tune.py`는 같은 환경이면 같은 결과).
- 검증 실험이 시나리오당 2회(30개)라 임계치가 평가 실험에 딱 맞춰졌을 가능성을 완전히 배제할 수 없습니다.
- 정상 DHCP 서버 오판(특징에 등록 서버 여부 없음)은 회피를 학습하지 않은 모델에서 임계치로도 안 없어집니다
  (확률 1.0으로 판정). P2의 특징 추가가 필요합니다.

### 공격별 결론 (규칙이 충분한가, AI가 필요한가)

| 공격 | 결론 | 근거 (13·14주차) |
|---|---|---|
| ARP 스푸핑 (느린 것·섞은 것 포함) | 규칙으로 충분 | 규칙 전부 탐지, 섞은 것은 규칙이 더 빠름 (1.15초 대 AI 6.25초) |
| 일반 MAC 플러딩·SYN flood | 규칙으로 충분, AI가 1초 빠름 | 규칙은 임계치를 넘을 때까지 창 하나를 더 기다림 |
| 정상 트래픽에 섞은 SYN flood | 규칙으로 충분 | 규칙 10/10, 회피 미학습 AI 6/10 |
| **느린 DHCP 고갈·느린 MAC 플러딩** | **AI 필요** | 규칙 0/10, AI 10/10 (회피 미학습도) |
| 느린 포트 스캔·스캔+정상 혼합 | 회피를 학습한 AI만 | 규칙·회피 미학습 AI 0/10, 회피 학습 AI는 평가 3/3 |
| 실제 망(Kitsune) ARP MitM | 둘 다 늦음 | 규칙·AI 모두 마지막 사칭(448.6초)에서 탐지 |

## 모델 비교와 처음 보는 공격 (`compare_models.py`, `anomaly.py`, 2026-12-27)

```bash
python3 model/compare_models.py --out model/results/model_compare.md       # 약 50초
python3 model/anomaly.py eval data/runs/* --ignore-alerts                  # 이상 알림 평가
sudo ./run_demo.sh dns_spoof --anomaly --controller=remote --no-model      # 실시간
```

- **알고리즘:** 세 모델 모두 42/42를 탐지했다. 임계치를 고른 뒤의 오탐은 랜덤 포레스트 0, 그래디언트 부스팅 2, 로지스틱 회귀 37.
- **처음 보는 공격:** 한 종류를 빼고 학습하면 분류 모델은 그 공격을 0/42 탐지한다(임계치 0.5로 낮춰도 5/42).
- **보완:** `anomaly.py`는 정상 트래픽의 최댓값만 기억하고 1.5배를 넘으면 알린다. 여유 1.5배는 검증 실험에서 평상시 알림이
  0이 되는 가장 작은 값으로 골랐다. 결과는 `results/anomaly.md`.
- **차단에 쓰지 않는 이유:** 공격에 반응한 피해자와 진짜 DHCP 서버도 정상 범위를 벗어난다. 공격자를 지목하지 못하므로 알림만 한다.
- **못 잡는 것:** 정상 범위 안에서 움직이는 공격(가짜 DHCP 서버, 느린 DHCP 고갈, 느린 포트 스캔). 이 셋은 규칙과 AI가 맡는다.

## 13주차: 반복 데이터 학습, ★ 회피 공격 비교, SHAP 설명

P1이 수집한 `datasets/w13_lab.tar.gz`(공격 시나리오 14종 × 10회 + 정상 60분, 실험 146개,
약 9만 행)로 학습·평가했습니다. 회피 공격 8종(`*_slow`, `mixed_*`)이 들어 있어 프로젝트 핵심
질문("규칙이 놓치는 회피 공격을 AI가 잡는가")을 처음으로 확인할 수 있습니다.
비교는 `model/compare.py`가 P5의 `eval/evaluate.py` 채점 기준(`evaluate_run`)을 그대로 써서
규칙(`alerts_rule.jsonl`, P1이 데이터와 함께 공유)과 AI를 같은 실험에서 나란히 셉니다.

두 가지 조건으로 학습했습니다.

| 조건 | 학습 | 평가 | 뜻 |
|---|---|---|---|
| **B (공정 비교)** `w13_unseen` | 일반 공격 6종·정상의 앞 7회 | 일반 공격·정상의 뒤 3회 + **회피 8종 10회 전부** | 규칙처럼 회피 공격을 **본 적 없는** AI |
| A `w13` | 14종·정상 모두 앞 7회 | 모두 뒤 3회 | 회피 공격도 학습한 AI |

### B: 회피 공격을 학습에 안 쓴 AI vs 규칙 (`results/w13_compare_unseen.md`)

| 시나리오 | 규칙 탐지 | AI 탐지 | 규칙 탐지시간 | AI 탐지시간 | AI 틀린 경보 |
|---|---|---|---|---|---|
| 일반 6종 (각 3회) | 18/18 | 18/18 | 0.87~1.71초 | 0.87~1.58초 | 1 |
| 정상 (3회, 30분) | – | – | – | – | 0 |
| arp_spoof_slow | 10/10 | 10/10 | 1.23 | 1.23 | 0 |
| **dhcp_starve_slow** | **0/10** | **10/10** | – | 1.21 | 36 |
| **mac_flood_slow** | **0/10** | **10/10** | – | 1.32 | 0 |
| mixed_arp_spoof | 10/10 | 10/10 | 1.15 | 6.25 | 0 |
| mixed_attack (스캔+정상) | 0/10 | 0/10 | – | – | 0 |
| mixed_syn_flood | 10/10 | 6/10 | 5.22 | 16.91 | 0 |
| port_scan_slow | 0/10 | 0/10 | – | – | 0 |
| syn_flood_slow | 10/10 | 10/10 | 6.60 | **3.40** | 0 |
| **합계** | **58/98** | **74/98** | | | **37 (정상 구간 0)** |

- **AI만 잡은 회피 공격: 느린 DHCP 고갈, 느린 MAC 플러딩 (20개 실험).** 규칙은 "초당 개수"
  임계치 아래로 속도를 낮추면 못 잡지만, AI는 개수가 아니라 창 하나의 모양(작은 패킷, 목적지 IP 없음,
  DHCP DISCOVER)으로 판정해서 잡습니다(아래 SHAP).
- **둘 다 못 잡은 것: 느린 포트 스캔, 스캔+정상 혼합 (20개).** 창 하나에 SYN·목적지 포트가 몇 개뿐이라
  정상과 구분되지 않습니다. port_scan의 SHAP 기여도도 다른 공격의 1/3 수준으로 약합니다.
- **AI가 더 느리거나 놓친 것: 정상 트래픽에 섞은 ARP 스푸핑·SYN flood.** 규칙은 ARP 충돌·SYN
  개수 하나만 보면 되지만, AI는 섞인 정상 트래픽 때문에 창 전체의 모양이 정상에 가까워집니다.
- **AI 틀린 경보 37개는 전부 정상 DHCP 서버(`…:fd`)를 dhcp_rogue로 본 것**입니다(느린 고갈 36, 일반 고갈 1). 느린 DHCP 고갈에
  서버가 OFFER로 계속 답하는 창이 가짜 서버처럼 보입니다. 특징에 "등록된 DHCP 서버인지"가 없어서
  생기는 문제로, 규칙은 서버 목록을 써서 피합니다(아래 "팀원 공유 사항" P2). 공격 구간 안의 경보라
  `eval`의 "정상구간오탐"에는 잡히지 않습니다.
- 정상 구간 오탐은 규칙·AI 모두 0입니다.

### A: 회피 공격도 학습한 AI (`results/w13_compare_seen.md`)

| | 규칙 | AI |
|---|---|---|
| 탐지 (평가 42개 실험) | 30/42 | **42/42** (회피 8종 24개 실험 모두) |
| 틀린 경보 (정상 구간) | 0 (0) | 36 (16) |

- 회피 공격을 몇 번 보여 주면 느린 포트 스캔·스캔 혼합까지 다 잡지만, 정상 구간 오탐이 16개로
  늘어납니다(정상 30분에 4개). 느린 공격의 창이 정상과 비슷해서, 이를 공격으로 배우면 비슷한 정상 창도
  공격으로 봅니다. **회피 공격을 학습에 넣는 것은 탐지율과 오탐의 교환**이며, 14주차 임계치·혼합 기준
  조정의 핵심 재료입니다.
- 행 단위로는 정상 19,746행 중 34행(0.17%)이 공격으로 판정됩니다(`metrics_w13.json`).
- 이 표는 P1이 보정한 `port_scan_slow` 라벨(PR #19 브랜치, `trim_labels`)이 반영되기 전 기준입니다.
  P1이 같은 명령으로 비교한 결과 보정 후 A는 틀린 경보 25 (정상 구간 10), B는 같았습니다
  (`eval/results/w14/label_trim_compare.md`).

### SHAP 설명 (경보 근거)

`infer.py`·`live_infer.py`의 AI 경보는 이제 `evidence.top_features`에 **이 공격 확률을 올린 특징
상위 4개(TreeSHAP)**를 담습니다(`evidence.method = "shap"`). data-format 2.4의 "AI: 상위 SHAP 특징"과
같습니다. 경보 요약에도 상위 2개가 붙습니다(예: `… dhcp_starve와 유사 (100%) — 근거 dhcp_discover=3, bytes=858`).
shap이 없으면 예전처럼 특징값 상위로 대신합니다.

```json
"evidence": {"proba": 1.0, "method": "shap", "explain_ms": 2.6,
  "top_features": [{"feature": "dhcp_discover", "value": 3.0, "shap": 0.39}, …]}
```

공격별로 판정을 주도한 특징 (B 모델, 평가 행 표본의 평균 |SHAP|):

| 공격 | 상위 특징 |
|---|---|
| arp_spoof | `arp_rep_unsolicited` 0.15, `arp_ip_conflicts` 0.13, `top_dst_share` 0.05 |
| dhcp_rogue | `dhcp_offer` 0.34, `tcp_syn` 0.08, `bytes` 0.08 |
| dhcp_starve | `dhcp_discover` 0.39, `bytes` 0.09 |
| mac_flood | `bytes` 0.18, `top_dst_share` 0.18, `dst_ips` 0.14 (작은 패킷, IP 목적지 없음) |
| syn_flood | `tcp_syn` 0.13, `pkts` 0.04 |
| port_scan | `tcp_rst_in` 0.05, `tcp_syn` 0.04, `dst_ports` 0.04 (모두 약함) |

- arp_spoof·dhcp·syn은 **규칙과 같은 신호**를 씁니다. 그래서 일반 공격은 규칙으로 충분합니다.
- mac_flood는 "작은 패킷 하나 + IP 목적지 없음"이라는 **모양**으로 판정합니다. 그래서 속도를 낮춘
  플러딩도 잡지만, Kitsune 실제 망에서 조용한 호스트(1초에 62바이트 1개)를 mac_flood로 오탐한 이유도
  이것입니다(위 "Kitsune" 절).
- SHAP 계산은 경보가 날 때만 합니다. 경보 하나당 중앙값 2.6ms(경보 425개. 최대값은 SHAP 계산기를
  처음 만드는 첫 경보)라 판정 속도에는 영향이 없고, 실시간에서는 시작할 때 계산기를 미리 만들어
  두며(`warm_up`) `ai_timing.json`의 `explain_ms`로 따로 잽니다.

## 실시간 추론 (12주차, `live_infer.py`)

실시간 캡처(`capture/live.py`, P2)가 `features_1s/5s.jsonl` 끝에 한 줄씩 붙이는 특징을
`capture/follow.py`로 따라 읽어, 들어오는 즉시 판정하고 `alerts_ai.jsonl`에 경보를 추가합니다.
판정 코드는 오프라인 `infer.py`와 같은 `AiDetector`입니다. P2·P4 파일은 바꾸지 않았고 따로 띄웁니다.

```bash
python3 model/train.py --all --exclude-run kitsune          # model/rf.joblib (기본 모델)
# 터미널 1: 실시간 캡처 + 규칙 (P2)
sudo PYTHONPATH=$PWD python3 capture/live.py --auto --rules
# 터미널 2: 실시간 AI. 실험 폴더를 root가 만들므로 sudo (SHAP 근거를 원하면 python3 대신
#          ~/.venvs/shap/bin/python3)
sudo PYTHONPATH=$PWD python3 model/live_infer.py --auto
# 터미널 3: 실험
sudo python3 env/run.py arp_spoof

# SDN 자동 차단까지: AI 경보도 컨트롤러 inbox로 (이미 막힌 대상의 반복 경보는 억제)
sudo PYTHONPATH=$PWD python3 model/live_infer.py --auto --inbox data/sdn/inbox.jsonl

# 이미 끝난 실험으로 판정 속도만 재기
python3 model/live_infer.py --run-dir data/runs/<run_id> --replay
```

끝나면 `<실험 폴더>/ai_timing.json`에 측정값을 남깁니다. sudo로 실행해도 만든 파일은 원래
사용자 소유로 돌려줍니다.

| 측정값 | 뜻 |
|---|---|
| `decision_ms` | 판정 1회(특징 → 확률) 시간. 기록 한 줄마다 잼 |
| `alert_delay_ms` | 창이 끝난 시각 → AI 경보를 쓴 시각 (캡처 대기 + 파일 확인 주기 + 판정) |
| `feature_lag_ms` | 창이 끝난 시각 → 특징이 파일에 쓰인 시각 (`live.py`의 `extra.lag_ms`) |

### 판정 1회 소요 시간 (`rf.joblib`, 1스레드)

| 측정 | 판정 수 | 판정 1회 중앙값 / 95% / 최대 |
|---|---|---|
| 재생: 실험망 arp_spoof | 238 | **4.5 / 9.9 / 14.2 ms** |
| 재생: 실험망 정상 10분 | 2,586 | 4.6 / 7.8 / 35.7 ms |
| 재생: Kitsune 실제 망 정상 51분 | 19,774 | 7.0 / 11.4 / 103.2 ms |
| 실시간 Mininet arp_spoof (`live.py` + `live_infer.py`, 12-03) | 255 | 8.9 / 18.8 / 24.2 ms |

재생 3줄은 2026-12-10 팀 표준 환경에서 잰 값입니다. 실시간 1줄은 12-03에 pip 최신판(scikit-learn
1.9.1) 가상환경으로 잰 값이라 팀 표준으로 다시 재야 합니다(14주차 최종 측정).

실시간 Mininet arp_spoof 실험(1회, 12-03) 결과:

| | 규칙 (`live.py --rules`) | AI (`live_infer.py`) |
|---|---|---|
| 탐지 | 1/1, 경보 4개, 오탐 0 | 1/1, 경보 4개, 오탐 0 |
| 탐지시간 (`eval`) | 1.88초 | 1.96초 |
| 창 끝 → 경보 | 375ms | 중앙값 471ms, 최대 513ms |

- 판정 자체는 5~10ms라 1초 창 주기에 비해 무시할 만합니다. 창 끝→경보 지연의 대부분은
  `live.py`가 늦은 패킷을 기다리는 0.3초(`--lag`)입니다.
- AI가 규칙보다 약 0.1초 늦은 이유: 규칙은 `live.py` 안에서 바로 판정하고, AI는 별도 프로세스가
  파일을 0.1초마다 확인하기 때문입니다.
- 한 줄씩 판정할 때는 랜덤포레스트를 1스레드로 둡니다(병렬 분배 비용이 판정보다 큼).
- 데모에서는 `run_demo.sh <시나리오> --ai`가 `live_infer.py`를 함께 띄웁니다.

## 구성

| 파일 | 내용 |
|---|---|
| `dataset.py` | 실험 폴더들의 `feat_host`에 라벨을 붙여 (X, y) 생성 |
| `train.py` | 랜덤포레스트 학습·평가(혼동행렬·특징중요도)·저장 |
| `infer.py` | 학습된 모델로 경보 생성 (판정 코드 `AiDetector`) |
| `live_infer.py` | 실시간 추론: 특징 파일을 따라 읽어 즉시 판정, 판정 시간 측정 |
| `compare.py` | 규칙 vs AI 시나리오별 비교표 (13주차) |
| `tune.py` | 학습/검증/평가 분할, 공격별 임계치 고르기, 규칙·AI·OR·AND 평가표 (14주차) |
| `thresholds.json` | 14주차에 고른 공격별 임계치 (`rf_w14_seen`용) |
| `thresholds_w15.json` | 15주차 배포 모델 `rf_w15_ctx`의 임계치 (최종 판정 기준) |
| `extra_normal_w15.txt` | 15주차 모델 학습에 더한 정상 실험 14회 |
| `kitsune_import.py` | Kitsune ARP MitM pcap → 실험 폴더(meta.json, labels.jsonl) 변환 |

## 라벨링

**P2의 `capture/label.py` 규칙을 그대로 호출**합니다. 그래서 `data/dataset/host_*.csv`의
`label`과 행 단위로 같습니다(11주차 데이터 15,197행 전부 일치 확인).

- 창 `[ts - win, ts]`와 공격 구간의 겹친 비율이 0.5 이상이면 그 공격, 아니면 normal.
  분모는 창 길이와 공격 길이 중 짧은 쪽이라 0.3초짜리 포트 스캔도 라벨됩니다.
- 해당 행: `host.mac == 공격자 MAC`, 또는 meta에 없는 MAC(가짜 MAC)이고 공격이
  `mac_flood`/`dhcp_starve`인 경우.
- 0 < 겹친 비율 < 0.5 인 **경계 창**은 학습·평가에서 기본 제외.

학습에서는 여기에 하나를 더 뺍니다(라벨은 바꾸지 않음).

- **흔적 없는 공격 창**: 공격 구간과 겹쳐 공격 라벨이 붙었지만 그 공격의 흔적이 전혀 없는 창
  (`dataset.EVIDENCE`. 예: dhcp_rogue인데 OFFER/ACK 0개). 11주차 데이터에서 이런 창은
  모든 호스트가 보내는 배경 패킷(1초에 3개, 210바이트)뿐이었고, `class_weight="balanced"`
  때문에 이 3행이 같은 모양의 정상 148행을 이겨 **정상 실험에서 오탐 15개**를 냈습니다.
  제외 후 오탐 0개.
- arp_spoof의 흔적은 위조 **응답**(`arp_rep`, `arp_grat`)만 봅니다(13주차에 `arp_req`를 뺌).
  요청까지 흔적으로 보면 `mixed_arp_spoof` 공격자의 평범한 ARP 요청 창도 공격으로 배워서, 정상 호스트의
  ARP 요청 2~3개짜리 창을 arp_spoof로 오탐했습니다(13주차 A 조건 정상 구간 오탐 51 → 16개,
  틀린 경보 전체 93 → 36개).

가짜 MAC 행에서 나온 경보는 공격자를 `mac: null`(미지정)으로 적습니다. 가짜 MAC을 공격자로
적으면 `eval`이 '공격자 오지정'(FP)으로 셉니다. 규칙 탐지기와 같은 방식입니다.

## 결과 (11주차 실험망 21개 + Kitsune 3개, 2026-12-10 팀 표준 환경으로 다시 만듦)

### 실험망 (`--tag lab`: 실험 14개로 학습, 시나리오별 마지막 실험 7개로 평가)

학습 10,026행 / 평가 5,008행. 아래 수치는 `python3 model/train.py --all --exclude-run kitsune --tag lab`로
다시 만들 수 있습니다(`model/metrics_lab.json`).

**혼동행렬** (행 단위, 행 = 정답, 열 = 예측, 대각선 = 맞힘)

| 정답 \ 예측 | arp_spoof | dhcp_rogue | dhcp_starve | mac_flood | normal | port_scan | syn_flood |
|---|---|---|---|---|---|---|---|
| arp_spoof | **35** | 0 | 0 | 0 | 0 | 0 | 0 |
| dhcp_rogue | 0 | **17** | 0 | 0 | 0 | 0 | 0 |
| dhcp_starve | 0 | 0 | **564** | 0 | 0 | 0 | 0 |
| mac_flood | 0 | 0 | 0 | **680** | 4 | 0 | 0 |
| normal | 0 | 0 | 0 | 0 | **3,682** | 0 | 0 |
| port_scan | 0 | 0 | 0 | 0 | 0 | **2** | 0 |
| syn_flood | 0 | 0 | 0 | 0 | 1 | 0 | **23** |

**클래스별 탐지율(재현율)·정밀도**

| 클래스 | 평가 행 | 탐지율 (맞힌 공격 / 실제 공격) | 정밀도 (맞은 판정 / 그 클래스로 판정) |
|---|---|---|---|
| arp_spoof | 35 | 1.000 (35/35) | 1.000 |
| dhcp_rogue | 17 | 1.000 (17/17) | 1.000 |
| dhcp_starve | 564 | 1.000 (564/564) | 1.000 |
| mac_flood | 684 | 0.994 (680/684) | 1.000 |
| port_scan | 2 | 1.000 (2/2) | 1.000 |
| syn_flood | 24 | 0.958 (23/24) | 1.000 |
| normal | 3,682 | – | 0.999 (공격 5행을 정상으로 놓침) |

**오탐율** (정상을 공격으로 판정한 비율)

- 행 단위: 정상 3,682행 중 0행 → **0.0%**
- 경보 단위(아래 표): 정상 전용 실험 10분 동안 AI 경보 0개, 공격 실험들의 정상 구간에서도 0개

`eval/evaluate.py` 결과(경보 단위):

| 공격 | AI 탐지 | AI 오탐 | AI 탐지시간 | 규칙 탐지 | 규칙 탐지시간 |
|---|---|---|---|---|---|
| arp_spoof | 1/1 | 0 | 1.43초 | 1/1 | 1.43초 |
| mac_flood | 1/1 | 0 | **1.01초** | 1/1 | 2.01초 |
| dhcp_starve | 1/1 | 0 | 1.10초 | 1/1 | 1.10초 |
| dhcp_rogue | 1/1 | 0 | 1.29초 | 1/1 | 1.29초 |
| syn_flood | 1/1 | 0 | **1.23초** | 1/1 | 2.23초 |
| port_scan | 1/1 | 0 | 0.22초 | 1/1 | 0.22초 |
| 정상(10분) | – | 0 | – | – | 0 |

규칙은 11월 23일 기준으로는 dhcp·syn·port 4종 규칙이 main에 없어 경보가 없었고, 지금은 P4의 11주차
규칙이 머지되어 6종 모두 탐지합니다. mac_flood·syn_flood는 AI가 1초 빠릅니다(규칙은 임계치를 넘을 때까지
창 하나를 더 기다림, P5 13주차 NOTES와 같은 결과).

특징 중요도 상위: `tcp_syn` 0.14, `bytes` 0.11, `dhcp_offer` 0.11, `dhcp_discover` 0.11, `pkts` 0.10.

### Kitsune (실제 IoT/사무망)

Kitsune 9종 중 우리 탐지 대상과 맞는 3종의 pcap을 `kitsune_import.py --kind …` →
`capture/extract.py`로 우리 `feat_host` 형식으로 바꿨습니다(115개 특징 CSV는 쓰지 않음).
Kitsune의 패킷 라벨은 실제 공격과 어긋나서, 공격 구간은 pcap에서 확인한 공격자 패킷 시각으로
정했습니다(근거는 `kitsune_import.py`의 PROFILES 주석).

| Kitsune | 우리 실험 | 내용 | 행(공격) |
|---|---|---|---|
| ARP MitM | `20170809-…-arp_spoof` | 공격자 `00:0c:29:6a:6c:64`, IP 사칭 ARP 응답 46개, 450초 | 4,735 (92) |
| OS Scan | `20170807-…-port_scan` | 같은 공격자가 게이트웨이 포트 65,535개를 24.5초에 스캔 + OS 탐지 프로브 0.7초 | 11,359 (32) |
| SYN DoS | `20170225-…-normal` | **공격 SYN이 캡처에 없음**(피해자 SYN-ACK만 있음) → 공격 전 51분을 정상 데이터로 | 19,774 (0) |

실험망으로만 학습한 모델로 Kitsune 3개 실험만 평가(`--test-run kitsune --tag lab2kit`,
`metrics_lab2kit.json`의 `report_by_source.kitsune`):

**혼동행렬** (Kitsune 35,796행, 학습한 7개 클래스 중 나온 것만)

| 정답 \ 예측 | arp_spoof | mac_flood | normal | port_scan |
|---|---|---|---|---|
| arp_spoof | **4** | 0 | 88 | 0 |
| normal | 0 | 18 | **35,654** | 0 |
| port_scan | 0 | 0 | 2 | **30** |

| 클래스 | 평가 행 | 탐지율 | 정밀도 |
|---|---|---|---|
| arp_spoof | 92 | **0.043** (4/92) | 1.000 |
| port_scan | 32 | **0.938** (30/32) | 1.000 |
| normal | 35,672 | – | 0.999 |

- 행 단위 오탐율: 정상 35,672행 중 18행(전부 mac_flood로 판정) → **0.05%**
- 경보 단위: 18행 → 경보 18개

| 평가 | 결과 |
|---|---|
| 경보: ARP MitM | AI·규칙 모두 448.6초(마지막 사칭에서야 탐지) |
| 경보: OS Scan | AI·규칙 모두 포트 스캔은 탐지(0.66초), OS 탐지 프로브(SYN 9개)는 놓침 → 1/2 |
| 경보: 실제 망 정상 51분 | **AI 오탐 18개**, 규칙 0개 |

- **실험망에서 배운 AI는 실제 망의 ARP MitM을 거의 못 잡습니다**(92행 중 4행). 실험망 공격은 ARP 응답을
  계속 보내지만 Kitsune 공격자는 46번 간헐적으로 보냈습니다. 실험망에서 배운 "응답 양" 기준이 맞지
  않습니다.
- 이 결과는 라이브러리 버전에 매우 민감합니다. 12-03에 pip 최신판(scikit-learn 1.9.1)으로 돌렸을 때는
  재현율 0.59, 경보 46.6초로 규칙보다 400초 빨랐지만, 팀 표준에서는 위와 같습니다. 즉 그때의 "AI가
  먼저 잡음"은 모델이 우연히 맞힌 것이고, **실제 망 ARP 일반화의 근거로 쓰면 안 됩니다.**
- 13주차에 ARP 스푸핑의 '흔적'에서 ARP 요청을 뺐습니다(아래 "라벨링"). 그래서 공격자의 정찰 단계
  (ARP 요청만 보낸 창) 23행이 평가에서 빠져 arp_spoof 평가 행이 115 → 92가 됐습니다.
- 실제 망 오탐 18개는 전부 **mac_flood**, 한 호스트(`00:0c:29:da:09:84`, 1초에 62바이트
  패킷 1개)에서 나왔습니다. 실험망의 가짜 MAC 행도 "MAC 하나가 작은 패킷 1개"라
  호스트 특징만으로는 구분되지 않습니다. 규칙은 구간 단위(`feat_seg`의 새 MAC 수)로 봐서 오탐이
  없습니다.
- 임계치를 0.7로 올리면 실제 망 오탐이 0개가 되고, 실험망 7종 탐지와 Kitsune 결과는 그대로입니다.
  14주차 임계치 조정에서 정합니다.
- 실험망+Kitsune로 학습(`labkit`)해도 실험망 test 결과는 같습니다. 이 모델로 Kitsune를
  평가하면 학습에 쓴 데이터라 점수가 의미 없습니다.

## 팀원 공유 사항 (P3 작업 중 알게 된 것)

모듈 담당자별로 알아 두면 좋은 내용입니다. 코드는 P3 폴더(`model/`)만 고쳤습니다.

### 전체

- **Kitsune 115개 특징 CSV는 쓰지 않기로 했습니다(A안 폐기, B안 채택).**
  CSV는 "패킷 1개 = 1행, AfterImage 115개 특징"이라 우리 `feat_host`(창 × 호스트, 20개)와 형식이
  다릅니다. ARP MitM CSV로 직접 학습해 보니 공격 "시기"를 외워 정상 재현율이 0.23에 그쳤습니다.
  그래서 pcap을 우리 `capture/extract.py`로 다시 처리했습니다. 이 때문에 README 10주차의
  "Kitsune 특징 추출기(AfterImage)와 특징을 맞춤"(P2) 작업은 **필요 없어졌습니다.**
- **Kitsune 9종 중 쓸 수 있는 것은 3종**(ARP MitM, OS Scan, SYN DoS)입니다. 나머지
  (Active Wiretap, SSDP Flood, SSL Renegotiation, Fuzzing, Video Injection, Mirai)는
  우리 탐지 대상이 아닙니다. MAC 플러딩·DHCP·DNS 공격은 Kitsune에 없어 실험망 데이터로만 학습합니다.
- **Kitsune의 패킷 라벨은 믿기 어렵습니다.** ARP MitM은 공격자가 나타나기 57초 전부터 '공격'이고
  위조 ARP 46개에는 '정상'이 붙어 있습니다. SYN DoS는 공격 SYN이 캡처에 없고 피해자 응답에
  라벨이 붙어 있습니다. Kitsune 수치를 인용할 때는 원본 라벨이 아닌 위 결과를 쓰세요.

### P2 (capture/)

- **Kitsune pcap은 패킷당 200바이트만 저장**되어 있어 저장된 길이로 센 `bytes`가 작습니다.
  13~14주차의 새 파서(`fastparse.py`)도 `p.size = len(data)`(저장된 길이)라 그대로입니다.
  pcap 레코드의 원래 길이(orig_len)를 쓰면 해결됩니다(실험망 캡처는 값이 같음). 아래 "한계" 참고.
- **새 `extract.py`(`pcapio.read_pcap`)는 pcapng를 못 읽습니다.** Kitsune pcap은 pcapng라
  아래 "Kitsune 데이터 다시 만들기"에 `editcap -F pcap` 변환 단계를 넣었습니다.
- **특징에 "등록된 DHCP 서버인지"가 없습니다.** 13주차 느린 DHCP 고갈(`dhcp_starve_slow`)에서
  정상 DHCP 서버(`…:fd`)가 OFFER로 계속 답하는 창을 AI가 dhcp_rogue로 36번 판정했습니다.
  규칙은 서버 목록(`legit_dhcp`)을 써서 피합니다. `feat_host`에 예를 들어
  `dhcp_offer_unregistered`(등록 안 된 서버의 OFFER 수)가 있으면 AI도 구분할 수 있습니다.
  → **15주차에 반영**: `rf_w15_ctx`의 `legit_dhcp` 특징(등록된 DHCP 서버인지). 회피 공격을 학습하지 않은 경우의 틀린 경보 10건이 0이 됐습니다.
- **`label.py` 규칙은 흔적 없는 공격 창도 공격으로 라벨합니다.** 공격 구간과 겹치기만 하면
  배경 패킷 3개(210바이트)만 있는 창도 dhcp_rogue·dhcp_starve가 됩니다(11주차 데이터 14행,
  Kitsune ARP 69행, 13주차 데이터 600행 — `port_scan_slow`는 라벨이 실제 스캔보다 약 30초 일찍
  시작해 71행, `mixed_arp_spoof`는 공격자가 섞어 보낸 정상 트래픽 창 400여 행).
  이 행 때문에 AI가 정상 실험에서 오탐 15개를 냈습니다. P3는 라벨은 그대로 두고
  학습에서만 뺍니다(`dataset.EVIDENCE`). `host_*.csv`를 쓰는 다른 사람도 주의하세요.
- 예전 `model/dataset.py`는 자체 규칙이라 P2 CSV와 라벨이 달랐습니다(5초 창 port_scan 0개 등).
  지금은 `label.py`를 그대로 호출하므로 P2가 규칙을 고치면 자동으로 따라갑니다.

### P4 (rules/)

- (해결됨) 11월 23일에는 11주차 규칙이 main에 없어 dhcp_starve, dhcp_rogue, syn_flood,
  port_scan 규칙 경보가 0개였습니다. 지금은 규칙 4종이 머지되어 13주차 데이터의 일반 공격 6종을
  모두 탐지합니다(위 13주차 표).
- 13주차 회피 공격 중 규칙이 놓친 4종 가운데 **느린 DHCP 고갈·느린 MAC 플러딩은 AI가 10/10 탐지**
  했습니다. 혼합 판정(14주차)에서 이 두 공격은 AI 쪽 경보를 살리는 것이 좋습니다.
- Kitsune ARP MitM에서 규칙은 마지막 사칭 시점(448.6초)에야 충돌을 잡았습니다. IP-MAC 대응표를
  처음 본 쌍으로 학습하는 방식이라 사칭이 간헐적이면 늦습니다.

### P5 (eval/, dashboard/)

- `eval/evaluate.py`는 경보의 공격자 MAC이 라벨의 공격자와 다르면 FP로 셉니다. 플러딩류에서
  가짜 MAC을 공격자로 적은 AI 경보가 전부 FP(362개)로 잡혀서, `infer.py`는 이제 가짜 MAC 경보를
  `attacker.mac = null`(미지정)로 냅니다. 대시보드에서 AI 경보의 공격자가 비어 있을 수 있습니다.
- 비교표에 Kitsune 실험을 넣을 때는 **실험망으로만 학습한 모델(`rf_lab.joblib`)**로 추론하세요.
  Kitsune를 학습에 넣은 모델로 Kitsune를 평가하면 점수가 의미 없습니다.
- **14주차 혼합 기준**: AI 경보를 `--thresholds model/thresholds.json`(모델 `rf_w14_seen.joblib`)으로
  만든 뒤 `eval/hybrid.py --mode or`를 돌리면 최종 기준의 혼합 경보가 됩니다. `hybrid.py`는 고치지
  않았습니다. 평가 실험 45개 기준 42/42 탐지, 틀린 경보 0(위 "14주차" 절). 최종 비교표에서 AI·혼합 줄은
  `tune.py`의 평가 실험 목록(시나리오별 마지막 3회)으로만 채점하세요.
- 13주차 비교표(2차본)는 `model/compare.py`로 만들 수 있습니다. 회피 공격 비교에는 회피 공격을
  학습에 안 쓴 `rf_w13_unseen.joblib`(B 조건)을 쓰세요. 평가 실험 목록은 `metrics_w13_unseen.json`의
  `test_runs`입니다.
- `eval`의 "정상구간오탐"은 공격 구간 밖 경보만 셉니다. 공격 중에 다른 공격·다른 공격자로 판정한
  경보(예: 느린 DHCP 고갈 중 정상 DHCP 서버를 dhcp_rogue로 본 AI 경보 36개)는 FP 열에만 잡힙니다.
- AI 경보의 `evidence.top_features` 형식이 바뀌었습니다(13주차, SHAP):
  `[{"feature", "value", "shap"}, …]`. 대시보드에서 근거를 보여 줄 때 쓰면 됩니다.

### Kitsune 데이터 다시 만들기

`data/`와 pcap은 저장소에 없습니다. UCI "Kitsune Network Attack Dataset"에서 `ARP_MitM`,
`OS_Scan`, `SYN_DoS`의 pcap zip을 받은 뒤(Ubuntu, 저장소 루트):

```bash
mkdir -p ~/kitsune_work && cd ~/kitsune_work
unzip ARP_MitM_pcap.pcapng.zip; unzip OS_Scan_pcap.pcapng.zip; unzip SYN_DoS_pcap.pcap.zip
editcap -r SYN_DoS_pcap.pcap syn_normal.pcap 1-2682349      # 공격 전 정상 구간만
# 새 extract.py는 pcapng를 못 읽으므로 pcap으로 변환 (kitsune_import.py는 pcapng를 읽음)
editcap -F pcap ARP_MitM_pcap.pcapng ARP_MitM_pcap_ext.pcap
editcap -F pcap OS_Scan_pcap.pcapng  OS_Scan_pcap_ext.pcap
editcap -F pcap syn_normal.pcap      syn_normal_ext.pcap
cd ~/ComputerNetwork01 && export PYTHONPATH=$PWD
python3 model/kitsune_import.py --kind arp_mitm       --pcap ~/kitsune_work/ARP_MitM_pcap.pcapng
python3 model/kitsune_import.py --kind os_scan        --pcap ~/kitsune_work/OS_Scan_pcap.pcapng
python3 model/kitsune_import.py --kind syn_dos_normal --pcap ~/kitsune_work/syn_normal.pcap
# 각 실험 폴더의 capture.pcap 링크를 변환본으로 바꿈
ln -sf ~/kitsune_work/ARP_MitM_pcap_ext.pcap data/runs/20170809-082447-arp_spoof/capture.pcap
ln -sf ~/kitsune_work/OS_Scan_pcap_ext.pcap  data/runs/20170807-121712-port_scan/capture.pcap
ln -sf ~/kitsune_work/syn_normal_ext.pcap    data/runs/20170225-082832-normal/capture.pcap
# 출력된 폴더마다 (새 파서라 각 1분 안팎. 2026-12-03 크롭 20만 패킷으로 절차 확인, 1.9초)
python3 capture/extract.py data/runs/<run_id>
python3 common/records.py check data/runs/<run_id>
```

`editcap`, `capinfos`는 `sudo apt install wireshark-common`으로 설치합니다.

## 한계 / 다음 단계

- **평가 표본**: 11주차는 시나리오당 test 실험 1개(port_scan 2행)라 근거가 약했고, 13주차 반복
  데이터(시나리오당 test 3회, 회피는 10회)로 보완했습니다. 다만 13주차도 같은 토폴로지·같은 공격
  설정·공격자는 항상 h4라서, 10회 모두 같은 결과를 다른 망에서의 근거로 쓸 수는 없습니다(P1 메모).
- **같은 토폴로지**: 실험망 데이터는 한 토폴로지에서 생성해 실제보다 쉬움. Kitsune(실제 망)에서
  ARP 재현율 0.04, 정상 51분 오탐 18개가 그 차이를 보여 줍니다.
- **라이브러리 버전에 따라 결과가 흔들림**: 같은 데이터·시드라도 scikit-learn·numpy 버전이 다르면 오탐 수와
  Kitsune ARP 결과가 크게 달라졌습니다(0.59 ↔ 0.04). 탐지 결론(회피 비교 74 대 58 등)은 두 환경에서
  같았습니다. 최종 숫자는 팀 표준 환경 기준입니다.
- **AI도 못 잡는 회피 공격**: 느린 포트 스캔·스캔+정상 혼합(13주차 B 0/20). 창 하나만 보는 특징으로는
  한계라, 긴 시간창(예: 60초 동안의 목적지 포트 수) 특징이 필요합니다.
- **회피 공격 학습 = 탐지율과 오탐의 교환**: 회피 공격까지 학습하면 42/42를 잡지만 정상 구간 오탐 16개
  (13주차 A). 14주차 임계치·혼합 기준에서 정할 문제입니다.
- **호스트 단위 플러딩 판정의 한계**: 조용한 호스트(작은 패킷 1개)를 mac_flood로 오판.
  플러딩류는 규칙(`feat_seg`)에 맡기거나, "처음 본 MAC" 같은 특징 추가(P2와 협의) 검토.
- **syn_flood의 실제 망 데이터 없음**: Kitsune SYN DoS에는 공격 SYN이 캡처되지 않았습니다.
- **Kitsune의 `bytes`가 작게 계산됨**: Kitsune pcap 3개는 모두 패킷당 앞 200바이트만 저장된
  캡처입니다(패킷의 59~93%가 잘림). `capture/extract.py`(P2)는 저장된 길이 `len(pkt)`로
  `bytes`를 세므로 Kitsune 실험의 `bytes`(특징 중요도 4위, 0.11)는 실제보다 작습니다.
  패킷 수·ARP/SYN 개수 등 다른 특징은 영향 없습니다. 원래 길이 `pkt.wirelen`을 쓰면 해결되며
  (잘리지 않은 실험망 캡처는 값이 같음), P2와 협의 후 Kitsune 3개를 다시 추출해야 합니다.
- (13주차 완료) 경보 근거를 SHAP으로 교체, 회피 공격 비교 2차본. 결과: "일반 공격은 규칙과 AI가
  같은 신호로 둘 다 잡고, AI의 가치는 속도를 낮춘 플러딩·고갈 같은 회피 공격에서 나온다." 다만 실제 망
  (Kitsune) ARP MitM은 AI도 규칙만큼 늦게(448.6초) 잡아서, 실험망 밖에서의 AI 이점은 확인되지 않았습니다.
- (14주차 완료) 혼합 판정 기준 = 규칙 OR (공격별 임계치 0.95의 AI). 위 "14주차" 절.
- **남은 일**: 최종 측정 때 실시간 Mininet으로 공격 6종을 최종 기준(`rf_w14_seen` + `thresholds.json`)으로
  한 번씩 돌려 판정 시간·탐지를 팀 표준 환경에서 다시 잼(12-03 실시간 값은 다른 환경).
