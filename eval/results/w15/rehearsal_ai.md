# 데모 리허설 (ai × 3)

2026-12-21, 팀 WSL2, scikit-learn 1.7.2, 모델 `rf_w14_seen`.
원본: `data/demo_logs/rehearsal-20261221-102332.md`

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| dhcp_starve_slow | ai | 실패 | 6 | 6.88 | - | 차단 없음 | data/runs/20261221-101617-dhcp_starve_slow |
| dhcp_starve_slow | ai | 실패 | 4 | 112.57 | - | 차단 없음 | data/runs/20261221-101902-dhcp_starve_slow |
| dhcp_starve_slow | ai | 통과 | 3 | 2.71 | 23.00 | - | data/runs/20261221-102155-dhcp_starve_slow |

통과 1 / 3
