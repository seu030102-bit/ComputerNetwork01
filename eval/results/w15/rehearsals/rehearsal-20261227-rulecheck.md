# 규칙 수정 뒤 실시간 재확인 (12월 27일)

부록 P 5절. 목적지 한 곳당 조건을 넣은 rules/detect.py로 영향을 받는 공격 장면을 한 번씩 다시 걸었다. LAB_NO_PCAP=1.

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---:|---:|---|---|
| port_scan | block | 통과 | 1 | 1.39 | 1.58 | - | data/runs/20261227-203653-port_scan |
| syn_flood | block | 통과 | 1 | 4.44 | 4.54 | - | data/runs/20261227-203719-syn_flood |
| port_scan_slow | block | 통과 | 1 | 22.46 | 22.64 | - | data/runs/20261227-203805-port_scan_slow |
| http_flood | block | 통과 | 1 | 1.45 | 1.60 | - | data/runs/20261227-203931-http_flood |
| http_flood_slow | block | 통과 | 1 | 5.40 | 5.45 | - | data/runs/20261227-204017-http_flood_slow |
| syn_flood_slow | block | 통과 | 1 | 5.45 | 5.61 | - | data/runs/20261227-204143-syn_flood_slow |

통과 6 / 6
