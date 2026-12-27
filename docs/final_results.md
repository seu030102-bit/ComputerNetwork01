# 최종 결과 요약 (Five Guys, AI 기반 LAN 보안 플랫폼)

> **12월 21일까지의 기록입니다(최종 보고서 부록 F).** 표의 규칙 결과는 저속 규칙을 넣기 전 값입니다. 예를 들어 느린 MAC 플러딩 규칙 0/10은 현재 규칙으로 10/10입니다. 표 C의 회피 4종 혼합 20/40은 당시 모델·규칙의 값이고, 최종 판정 기준(규칙 또는 AI, 임계치 0.95)은 다른 평가 데이터(학습에 쓰지 않은 45회)에서 42/42입니다. 최종 수치는 [최종 보고서](final_report_ko.md)와 [현재 규칙 재평가](../eval/results/w15/rules_current.md)를 따릅니다.

보고서·발표가 같은 숫자를 쓰도록 출처를 한 곳에 모읍니다.
각 표 아래에 출처 파일과 PR 번호를 명시합니다.
관련 PR #13·#18·#19·#20·#21·#23·#25는 main에 머지되어 있습니다.
2026-12-21 팀 WSL 라이브 실측은 `eval/results/w15/live_wsl.md`에 있습니다.

---

## 표 A — 데이터셋

| 항목 | w11 (실험망) | w13 (실험망) |
|---|---|---|
| 실험 수 | 21 | 146 |
| 시나리오 수 | 6종 + 정상 | 14종 + 정상 |
| 공격 실험 | 18 | 140 |
| 정상 전용 실험 | 3 | 6 |
| 정상 트래픽 (전용 실험) | 32.0분 | 60.3분 |
| 라벨 검증 실패 | 0 | 0 |
| 라벨 검증 경고 | 0 | 31 |

출처:
- `datasets/w11_verify.md` — w11 시나리오별 수집 현황
- `datasets/w13_verify.md` — w13 시나리오별 수집 현황
- `docs/w13_collect.md` — "146개 실험, 라벨 검증 실패 0개, 경고 31개"

---

## 표 B — 규칙 vs AI vs 혼합(OR) 탐지율·FP (w13 반복 실험 10회/시나리오)

| 시나리오 | rule 탐지율 | rule FP | AI 탐지율 | AI FP | hybrid(OR) 탐지율 | hybrid FP |
|---|---|---|---|---|---|---|
| arp_spoof | 10/10 | 0 | 10/10 | 0 | 10/10 | 0 |
| arp_spoof_slow | 10/10 | 0 | 10/10 | 0 | 10/10 | 0 |
| dhcp_rogue | 10/10 | 0 | 10/10 | 0 | 10/10 | 0 |
| dhcp_starve | 10/10 | 0 | 10/10 | 5 | 10/10 | 5 |
| **dhcp_starve_slow** | **0/10** | 0 | 10/10 | 36 | 10/10 | 36 |
| mac_flood | 10/10 | 0 | 10/10 | 0 | 10/10 | 0 |
| **mac_flood_slow** | **0/10** | 0 | 10/10 | 0 | 10/10 | 0 |
| mixed_arp_spoof | 10/10 | 0 | 10/10 | 0 | 10/10 | 0 |
| **mixed_attack** | **0/10** | 0 | **0/10** | 0 | **0/10** | 0 |
| mixed_syn_flood | 10/10 | 0 | 5/10 | 0 | 10/10 | 0 |
| normal (6개) | — | 0 | — | 0 | — | 0 |
| port_scan | 10/10 | 0 | 10/10 | 6 | 10/10 | 6 |
| **port_scan_slow** | **0/10** | 0 | **0/10** | 0 | **0/10** | 0 |
| syn_flood | 10/10 | 0 | 10/10 | 0 | 10/10 | 0 |
| syn_flood_slow | 10/10 | 0 | 10/10 | 0 | 10/10 | 0 |

FP는 공격 구간 안에서의 attack 오분류 포함(정상 구간 FP는 모두 0).
- dhcp_starve FP=5, dhcp_starve_slow FP=36: `attack="dhcp_rogue"` 오분류 (`eval/evaluate.py classify_alert`)
- port_scan FP=6: `attack="syn_flood"` 오분류

출처: `eval/results/w14/NOTES.md` — Table 1 (PR #21)

---

## 표 C — 회피 공격 비교

### C-1. P5 기준 (w13 × 혼합 비교, 출처: PR #21)

| 탐지기 | 회피 4종 탐지율 (40회) | AI 탐지 시간 중앙값 (회피 2종) |
|---|---|---|
| rule | 0/40 | — |
| AI | 20/40 | mac_flood_slow 1.17s (평균 1.32s), dhcp_starve_slow 1.22s (평균 1.21s) |
| hybrid (OR) | 20/40 | — |

회피 4종: dhcp_starve_slow·mac_flood_slow (AI 탐지) + mixed_attack·port_scan_slow (두 탐지기 모두 미탐).

### C-2. P3 공정 비교 (평가 98개 공격 실험, 회피 포함 미학습 조건, 출처: PR #18, 머지됨)

| 탐지기 | 전체 탐지 (98 공격) | AI 오탐 (전체) | 정상 구간 오탐 |
|---|---|---|---|
| rule | 58/98 | — | 0 |
| AI (rf_w13_unseen) | **74/98** | 37 | 0 |

느린 DHCP 고갈/느린 MAC 플러딩: rule 0/10·0/10, AI 10/10·10/10.
느린 포트 스캔/혼합 공격: 양쪽 모두 0/10.

출처: PR #18 본문 "회피 공격을 학습에 안 쓴 AI vs 규칙" 표 (`[P3] 12-13주차`, 머지됨)

---

## 표 D — 대응 시간

### D-1. 탐지 시간 (w13 반복 실험 10회, 출처: `eval/results/w15/response_time.md`)

| 시나리오 | rule 중앙값(s) | AI 중앙값(s) | hybrid 중앙값(s) |
|---|---|---|---|
| arp_spoof | 1.19 | 1.19 | 1.19 |
| arp_spoof_slow | 1.25 | 1.25 | 1.25 |
| dhcp_rogue | 1.12 | 1.12 | 1.12 |
| dhcp_starve | 1.23 | 1.21 | 1.21 |
| dhcp_starve_slow | — | 1.22 | 1.22 |
| mac_flood | 1.25 | 1.19 | 1.19 |
| mac_flood_slow | — | 1.17 | 1.17 |
| mixed_arp_spoof | 1.10 | 6.10 (5s창) | 1.10 |
| mixed_syn_flood | 4.15 | 14.09 (5s창) | 4.15 |
| port_scan | 0.41 | 1.19 | 0.41 |
| syn_flood | 1.35 | 1.19 | 1.19 |
| syn_flood_slow | 7.98 | 3.43 | 3.43 |

### D-2. 차단 시간 (w14 실시간 5회 + w15 리허설 1회)

공식 반복 측정은 표 D-2가 아니라 `eval/results/w14/response_time.md`의 공격별 5회입니다.
2026-12-21 팀 WSL `rehearsal.py --set all` 1회 값은 아래와 같습니다.

| 장면 | 탐지(s) | 차단(s) | 탐지→차단(s) |
|---|---|---|---|
| arp_spoof | 1.64 | 1.69 | 0.05 |
| mac_flood | 2.92 | 2.94 | 0.02 |
| dhcp_starve | 6.78 | 6.89 | 0.11 |
| dhcp_rogue | 2.81 | 2.91 | 0.10 |
| port_scan | 1.73 | 1.87 | 0.14 |
| syn_flood | 5.15 | 5.32 | 0.17 |
| port_scan_slow | — | — | 규칙 경보 없음 (대본대로) |
| mac_flood_slow | — | — | 규칙 경보 없음 (대본대로) |

출처: `eval/results/w15/rehearsal_all.md`. 통과 8/8.
AI 장면 3회는 `eval/results/w15/rehearsal_ai.md` (통과 1/3).

---

## 표 E — 실시간 처리 성능

### E-1. 캡처·특징 계산 처리 속도

| 항목 | 수치 | 조건 |
|---|---|---|
| 오프라인 파서 처리 (normal) | **73,259 pps (×14)** | 패킷 5만 개, WSL |
| 오프라인 파서 처리 (mac_flood) | **65,002 pps (×11)** | 패킷 5만 개, WSL |
| 실시간 무누락 한계 | **20,000 pps** | veth + tcpreplay, 6초 |
| 실험망 최대 패킷 수 | 4,184 pps | port_scan 순간 |
| 여유 배수 | 5~10× | 실험망 최대 대비 |
| 특징 기록 지연 (중앙값) | **310~370 ms** | 창 끝 후 0.3s 대기 포함 |

출처: `capture/README.md` — "캡처 처리 속도" 절 (PR #15)

### E-2. AI 판정 속도

| 항목 | 수치 | 조건 |
|---|---|---|
| 판정 1회 중앙값 | **8.9 ms** | 실시간 Mininet arp_spoof |
| SHAP top-features 추가 시 | 추가 측정 필요 | pip install shap 필요 |

출처: PR #18 본문 "실시간 Mininet arp_spoof: 판정 1회 중앙값 8.9ms" (머지됨)

---

## 한계

| 한계 | 근거 |
|---|---|
| mac_flood·dhcp_starve 는 포트 단위 차단 | 가짜 MAC이라 경보에 MAC·포트가 없음. `sdn/portwatch.py`가 packet_in 입구 포트로 차단. 같은 포트의 다른 호스트도 함께 막힘. 느린 `dhcp_starve_slow` AI 장면은 팀 WSL에서 3회 중 1회만 차단 |
| port_scan_slow·mixed_attack 미탐 | 규칙·AI 모두 0/10. port_scan_slow는 흔적이 라벨보다 ~30s 늦게 시작(`datasets/w13_verify.md`). mixed_attack은 배경 트래픽 속 느린 스캔으로 특징이 정상과 거의 구분되지 않음(`model/README.md`, PR #18) |
| 단일 토폴로지·공격자 반복 | 모든 146개 실험이 동일 토폴로지(h1–h4, gw, dhcp, s1)·공격자 h4. 다른 망 일반화 불확실 |
| 학습 데이터 소규모 | rf_w11: w11 21개 실험(6종+정상)만. 느린 변형(8종) 훈련셋에 없어 일반화에 의존 |
| 라벨 오프셋 (port_scan_slow) | 흔적이 라벨 시작보다 ~30s 늦어 흔적 없는 창 발생. `datasets/w13_verify.md` |
| LLM `--llm` 반복 측정 없음 | Gemini 성공은 ARP 스푸핑 라이브 1회다. 공격 6종·정상 장시간 오탐은 재지 않았다. Cursor SDK 라이브는 호출 지연으로 LLM 경보가 없었다 (`eval/results/w15/llm_live.md`) |

---

## 출처 PR

| 표 | 출처 PR | 내용 |
|---|---|---|
| C-2 (P3 공정 비교) | PR #18, 머지됨 | 규칙 58/98, AI 74/98, AI 오탐 37 |
| E-2 (AI 판정 속도) | PR #18, 머지됨 | 8.9ms |
| — | PR #13, 머지됨 | P4 사전 차단(DHCP 대응표 → pre_drop ARP 차단) |
| — | PR #19, 머지됨 | 게이트웨이·DHCP 서버를 사후 차단에서 면제 (P1) |
| — | PR #20, 머지됨 | LLM 경보 분석가(Claude API) |
| — | PR #21, 머지됨 | 표 B, C-1 |
| — | PR #22, 머지됨 | P5 showcase |
| — | PR #23, 머지됨 | P3 혼합 판정 기준·임계치 조정 |
| 15주차 라이브 | `eval/results/w15/live_wsl.md` | 팀 WSL 리허설·사전 차단·DHCP ACK |
| 15주차 LLM | `eval/results/w15/llm_live.md` | Cursor SDK 라이브는 LLM 경보 없음. Gemini `arp_spoof` 탐지·차단 성공. `arp_spoof_unblock`에서 공격 종료 뒤 공격자 해제 `ok=true` |
