# 데모 리허설 (all × 1)

2026-12-21, 팀 WSL2. 원본: `data/demo_logs/rehearsal-20261221-101357.md`

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| arp_spoof | block | 통과 | 1 | 1.64 | 1.69 | - | data/runs/20261221-100501-arp_spoof |
| mac_flood | block | 통과 | 2 | 2.92 | 2.94 | - | data/runs/20261221-100603-mac_flood |
| dhcp_starve | block | 통과 | 3 | 6.78 | 6.89 | - | data/runs/20261221-100654-dhcp_starve |
| dhcp_rogue | block | 통과 | 1 | 2.81 | 2.91 | - | data/runs/20261221-100806-dhcp_rogue |
| port_scan | block | 통과 | 1 | 1.73 | 1.87 | - | data/runs/20261221-100910-port_scan |
| syn_flood | block | 통과 | 1 | 5.15 | 5.32 | - | data/runs/20261221-100941-syn_flood |
| port_scan_slow | evade | 통과 | 0 | - | - | - | data/runs/20261221-101032-port_scan_slow |
| mac_flood_slow | evade | 통과 | 0 | - | - | - | data/runs/20261221-101224-mac_flood_slow |

통과 8 / 8
