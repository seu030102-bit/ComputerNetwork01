# 13주차 규칙·AI·혼합 3자 비교 (1차본, P5)

## 재현 방법

```bash
tar xzf datasets/w11_lab.tar.gz                                    # 실험 21개 → data/runs/
export PYTHONPATH=$PWD
for d in data/runs/*/; do python3 rules/detect.py "$d"; done        # 규칙 경보
python3 model/train.py --all --exclude-run kitsune --tag lab       # AI 학습 (실험 단위 분할)
for d in data/runs/*/; do python3 model/infer.py "$d" --model model/rf_lab.joblib; done
python3 eval/hybrid.py --all                                       # 혼합 경보 (or)
# AI가 학습에 쓰지 않은 실험 7개(시나리오별 마지막 실험, metrics_lab.json의 test_runs)로만 비교
python3 eval/report.py data/runs/20261121-141732-arp_spoof data/runs/20261121-141825-mac_flood \
  data/runs/20261121-141906-dhcp_starve data/runs/20261121-142000-dhcp_rogue \
  data/runs/20261121-142140-syn_flood data/runs/20261121-144424-normal \
  data/runs/20261121-232904-port_scan --week w13
```

## 결과 요약 (평가용 실험 7개)

| 공격 | 규칙 탐지 시간(s) | AI 탐지 시간(s) | 혼합(or) 탐지 시간(s) | 탐지율 (셋 다) |
|---|---|---|---|---|
| arp_spoof | 1.43 | 1.43 | 1.43 | 1/1 |
| mac_flood | 2.01 | **1.01** | **1.01** | 1/1 |
| dhcp_starve | 1.10 | 1.10 | 1.10 | 1/1 |
| dhcp_rogue | 1.29 | 1.29 | 1.29 | 1/1 |
| syn_flood | 2.23 | **1.23** | **1.23** | 1/1 |
| port_scan | 0.22 | 0.22 | 0.22 | 1/1 |
| 정상 10분 오탐 | 0 | 0 | 0 | |

- 세 방식 모두 6종 전부 탐지, 정상 구간 오탐 0.
- AI는 MAC 플러딩·SYN flood에서 규칙보다 **1초 빨랐음**. 규칙은 임계치를 넘을 때까지 창 하나를 더 기다리기 때문.
- 혼합(or)은 둘 중 빠른 쪽을 따라가므로 AI와 같음. 혼합(and, `--mode and`)은 둘 다 낼 때까지 기다리므로 규칙과 같은 시간(mac_flood 2.01, syn_flood 2.23)이고 오탐 0은 동일.
- 참고: 학습에 쓴 실험 14개에서도 규칙 12/12(평균 1.41초), AI 12/12(평균 1.16초), 오탐 0.

## 한계 (2차본에서 보완)

- 공격별 평가 실험이 **1개씩**이라 숫자 차이를 일반화하기 어려움 → P1의 13주차 반복 실험(공격별 10회) 데이터로 다시 돌릴 것.
- **회피 공격(`*_slow`, `mixed_*`) 데이터가 아직 없음**. 프로젝트 핵심 질문("규칙이 놓치는 회피 공격을 AI가 잡는가")은 이 데이터가 들어와야 답할 수 있음.
- 혼합 판정 기준(투표·가중치)은 14주차 P3 작업. 지금은 or/and 두 가지만 비교.
- 대응 시간(공격 → 차단)은 SDN 차단 기록(`actions.jsonl`)이 있는 실시간 실험이 필요해 이 표에서는 비어 있음(14주차 P5).
