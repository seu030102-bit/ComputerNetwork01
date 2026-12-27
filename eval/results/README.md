# 실험 결과 안내

최종 수치는 [최종 보고서](../../docs/final_report_ko.md)에 있고, 이 폴더는 그 원자료입니다. 실험 1회마다의 원본 기록(라벨·특징·경보·차단)은 [`data/`](../../data/README.md)에 있습니다.
**보고서가 쓰는 최종 결과는 `w15/`에 있습니다.** `w11`~`w14`는 주차별 중간 기록이라 당시 코드 기준의 수치입니다.

## 보고서 부록 (최종 결과)

| 부록 | 파일 | 내용 |
|---|---|---|
| A | [w15/rules_current.md](w15/rules_current.md) | 현재 규칙으로 146회 재평가, 최종 판정 기준(규칙 또는 AI) 비교 |
| B | [w15/live_repeat_20261227_stats.md](w15/live_repeat_20261227_stats.md) | 최종 코드의 실시간 반복 실험 통계 (실행 99회, 기본 8개 장면은 10회씩) |
| C | [w15/llm_gemini_20261226.md](w15/llm_gemini_20261226.md) | LLM 7종 첫 실측과 차단 해제 결함 |
| D | [w15/dhcp_join.md](w15/dhcp_join.md) | 정상 기기 동시 접속과 DHCP 포트 판별 |
| E | [w15/live_repeat_appendix.md](w15/live_repeat_appendix.md) | 날짜별 실시간 실험 원본 기록 |
| G | [w15/ext_scenes_20261226.md](w15/ext_scenes_20261226.md) | DNS·HTTP 공격, 스위치 3대, 동시 공격 |
| H | [w15/llm_live_20261227.md](w15/llm_live_20261227.md) | LLM 실시간 재측정 |
| I | [w15/fresh_ubuntu_20261227.md](w15/fresh_ubuntu_20261227.md) | 새 Ubuntu에서 재현 확인 |
| J | [w15/impact_20261227.md](w15/impact_20261227.md), [재생 페이지](w15/damage_replay.html) | 차단 끔/켬 피해 비교 |
| N | [w15/normal_load_20261227.md](w15/normal_load_20261227.md) | 정상 60분, 시스템 부하, DHCP 우회 공격 |
| O | [w15/scale_20261227.md](w15/scale_20261227.md) | 규모 확장: 스위치 10대, 호스트 47대 |
| P | [w15/real_traffic_20261227.md](w15/real_traffic_20261227.md) | 실제 사용자 트래픽 재생 (공개 캡처 CTU-Normal) |
| Q | [w15/fp_evasion_20261227.md](w15/fp_evasion_20261227.md) | 실제 트래픽 오탐 줄이기, 새 캡처 4개 검증, 확장 특징 AI, 학습하지 않은 회피 공격 실시간 재시험 ([리허설 표](w15/rehearsals/rehearsal-20261227-fpfix.md)) |
| R | [w15/http_sustain_20261228.md](w15/http_sustain_20261228.md) | HTTP 플러드는 계속될 때만, 처음 받은 캡처 3개, 학습하지 않은 회피 공격을 지금 캡처로 다시 재기 ([리허설 표](w15/rehearsals/rehearsal-20261228-http.md)) |

부록 F는 [`docs/final_results.md`](../../docs/final_results.md), K~M은 [`model/results/`](../../model/results)에 있습니다.

## 그 밖의 w15 기록

| 파일 | 내용 |
|---|---|
| [w15/response_time.md](w15/response_time.md), [response_time.png](w15/response_time.png) | 공격 → 탐지 → 차단 대응 시간표 |
| [w15/llm_replay_20261226.md](w15/llm_replay_20261226.md) | 저장된 실험을 LLM에 다시 넣어 본 결과 (재생 시험, 실시간 결과와 따로 봄) |
| [w15/live_repeat_20261226_stats.md](w15/live_repeat_20261226_stats.md), [w15/live_repeat_stats.md](w15/live_repeat_stats.md) | 12월 26일, 12월 23~24일 반복 실험 통계 (이전 코드) |
| [w15/live_wsl.md](w15/live_wsl.md), [w15/llm_live.md](w15/llm_live.md) | 12월 21일 팀 WSL 실측 |
| [w15/rehearsal_all.md](w15/rehearsal_all.md), [w15/rehearsal_ai.md](w15/rehearsal_ai.md), [w15/rehearsals/](w15/rehearsals) | 시연 리허설 기록 |
| [w15/ai_scene_sandbox.md](w15/ai_scene_sandbox.md) | AI 장면 검증 환경 측정 |
| [w15/api_excluded_results.md](w15/api_excluded_results.md) | 외부 API 없이 한 규칙 기반 실험 정리와, 당시 API 호출이 안 돼 마치지 못한 LLM 측정 계획 (이후 결과는 부록 C·H) |
| [w15/dhcp_port_decision.csv](w15/dhcp_port_decision.csv) | DHCP 포트 판별 원자료 |

## 주차별 중간 기록

| 폴더 | 내용 |
|---|---|
| [w11/](w11), [w11_rules.md](w11_rules.md) | 11주차 규칙 탐지 첫 평가 |
| [w13/](w13) | 13주차 146회 수집과 규칙·AI·혼합 비교 1차본 |
| [w14/](w14) | 회피 공격을 넣은 비교 2차본, 대응 시간, 라벨 보정 |
| [summary.md](summary.md), [showcase/](showcase) | 시연용 소규모 실험 보고서 |
| `demo/` | `run_demo.sh`가 실행할 때마다 새로 쓰는 시연 출력이라 제출 압축본에는 넣지 않음 |

각 주차 폴더의 `report.html`은 `eval/report.py`가 만든 그림 보고서입니다.
