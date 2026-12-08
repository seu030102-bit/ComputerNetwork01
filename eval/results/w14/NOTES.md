# W14 실험 노트 — 규칙·AI·혼합 3자 비교 2차본 (회피 공격 포함)

작성: P5 (Sangeon Park) · 2026-12-08

---

## 재현 명령

```bash
# 1. AI 모델 학습 (w11 실험 데이터, kitsune 제외)
python3 model/train.py --all --exclude-run kitsune --tag w11
# → model/rf_w11.joblib, model/metrics_w11.json

# 2. w13 전체 AI 추론
for d in data/w13_runs/*/; do
  python3 model/infer.py "$d" --model model/rf_w11.joblib
done

# 3. w13 혼합 경보 생성 (OR 모드)
for d in data/w13_runs/*/; do
  python3 eval/hybrid.py "$d" --mode or
done

# 4. w14 보고서 생성 (시나리오별 집계)
python3 eval/report.py data/w13_runs/*/ --week w14 --group scenario --out eval/results/w14
```

---

## Table 1 — 시나리오 × 탐지기 탐지율 / TP / FP

> 각 시나리오 10개 실험 (normal 6개). 혼합은 OR 모드.

| 시나리오 | 탐지기 | 탐지율 | TP | FP |
|---|---|---|---|---|
| arp_spoof | rule | 10/10 | 40 | 0 |
| arp_spoof | ai | 10/10 | 40 | 0 |
| arp_spoof | hybrid | 10/10 | 40 | 0 |
| arp_spoof_slow | rule | 10/10 | 60 | 0 |
| arp_spoof_slow | ai | 10/10 | 60 | 0 |
| arp_spoof_slow | hybrid | 10/10 | 60 | 0 |
| dhcp_rogue | rule | 10/10 | 34 | 0 |
| dhcp_rogue | ai | 10/10 | 34 | 0 |
| dhcp_rogue | hybrid | 10/10 | 34 | 0 |
| dhcp_starve | rule | 10/10 | 34 | 0 |
| dhcp_starve | ai | 10/10 | 40 | 5 |
| dhcp_starve | hybrid | 10/10 | 40 | 5 |
| **dhcp_starve_slow** | rule | **0/10** | 0 | 0 |
| **dhcp_starve_slow** | ai | 10/10 | 70 | 36 |
| **dhcp_starve_slow** | hybrid | 10/10 | 70 | 36 |
| mac_flood | rule | 10/10 | 20 | 0 |
| mac_flood | ai | 10/10 | 30 | 0 |
| mac_flood | hybrid | 10/10 | 30 | 0 |
| **mac_flood_slow** | rule | **0/10** | 0 | 0 |
| **mac_flood_slow** | ai | 10/10 | 70 | 0 |
| **mac_flood_slow** | hybrid | 10/10 | 70 | 0 |
| mixed_arp_spoof | rule | 10/10 | 60 | 0 |
| mixed_arp_spoof | ai | 10/10 | 60 | 0 |
| mixed_arp_spoof | hybrid | 10/10 | 60 | 0 |
| **mixed_attack** | rule | **0/10** | 0 | 0 |
| **mixed_attack** | ai | **0/10** | 0 | 0 |
| **mixed_attack** | hybrid | **0/10** | 0 | 0 |
| mixed_syn_flood | rule | 10/10 | 60 | 0 |
| mixed_syn_flood | ai | 5/10 | 5 | 0 |
| mixed_syn_flood | hybrid | 10/10 | 62 | 0 |
| normal | rule | — | 0 | 0 |
| normal | ai | — | 0 | 0 |
| normal | hybrid | — | 0 | 0 |
| port_scan | rule | 10/10 | 10 | 0 |
| port_scan | ai | 10/10 | 10 | 6 |
| port_scan | hybrid | 10/10 | 10 | 6 |
| **port_scan_slow** | rule | **0/10** | 0 | 0 |
| **port_scan_slow** | ai | **0/10** | 0 | 0 |
| **port_scan_slow** | hybrid | **0/10** | 0 | 0 |
| syn_flood | rule | 10/10 | 30 | 0 |
| syn_flood | ai | 10/10 | 30 | 0 |
| syn_flood | hybrid | 10/10 | 30 | 0 |
| syn_flood_slow | rule | 10/10 | 60 | 0 |
| syn_flood_slow | ai | 10/10 | 69 | 0 |
| syn_flood_slow | hybrid | 10/10 | 69 | 0 |

---

## 주요 발견

### 회피 공격 (slow/mixed) — 탐지기별 대응

| 시나리오 | 규칙 | AI | 혼합(OR) |
|---|---|---|---|
| dhcp_starve_slow | ❌ 0/10 | ✅ 10/10 | ✅ 10/10 |
| mac_flood_slow | ❌ 0/10 | ✅ 10/10 | ✅ 10/10 |
| mixed_attack | ❌ 0/10 | ❌ 0/10 | ❌ 0/10 |
| port_scan_slow | ❌ 0/10 | ❌ 0/10 | ❌ 0/10 |

- **slow 변형**: 규칙 임계치를 우회하는 저속 공격은 AI 단독으로만 탐지 가능.  
  OR 혼합은 AI 결과를 그대로 흡수하므로 동일하게 탐지.
- **mixed_attack / port_scan_slow**: 규칙도 AI도 모두 놓침 — 두 탐지기가 모두 없는 패턴.  
  14주차 P3 가중치 작업 또는 추가 특징 엔지니어링 필요.
- **mixed_syn_flood**: OR 혼합이 rule(10/10)의 커버리지를 보완해 AI 단독(5/10) 보다 우수.

### 혼합 경보 수 (전체 146개 runs)

| 모드 | 경보 합계 |
|---|---|
| OR | 622 |
| AND | 338 |

AND 모드는 오탐을 줄이지만 경보 수도 절반 가까이 감소.  
실제 운영 환경에서는 OR(탐지율 우선) vs AND(오탐 억제)를 목적에 따라 선택 필요.

### 오탐 (정상 구간)

- 정상 6개 실험: 규칙 FP=0, AI FP=0, 혼합 FP=0.
- `dhcp_starve`, `dhcp_starve_slow`: AI FP=5, 36 (공격 시나리오 내 오탐).
- `port_scan` AI FP=6: 포트 스캔 직전/직후 창 오탐.

---

## 출력 파일

| 파일 | 설명 |
|---|---|
| `summary.md` | 시나리오별 탐지 성능 요약 표 |
| `detect_rate.png` | 시나리오별 탐지율 막대 차트 |
| `detect_time.png` | 시나리오별 평균 탐지 시간 차트 |
| `false_pos.png` | 정상 구간 오탐 차트 |
| `report.html` | 실험 카드 보고서 (차트 내장) |
| `NOTES.md` | 이 파일 |
