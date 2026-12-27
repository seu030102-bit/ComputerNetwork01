# 오탐 수정·확장 모델 뒤 실시간 재시험 (12월 27일 22:43~23:17)

부록 Q 6절. 이 브랜치의 코드(맺어진 연결·자기 주소 ARP·포트 53 DNS·새 MAC 확인, 배포 모델 rf_w15_ctx)로 장면을 한 번씩 다시 걸었다. LAB_NO_PCAP=1. 마지막 묶음(ai × 3)만 느린 공격을 배우지 않은 모델 rf_w15_ctx_unseen으로 돌렸다.

## (mixed × 1)

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| mixed_attack | block | 통과 | 1 | 14.05 | 14.15 | - | data/runs/20261227-224305-mixed_attack |
| mixed_syn_flood | block | 통과 | 1 | 5.43 | 5.47 | - | data/runs/20261227-224432-mixed_syn_flood |
| mixed_arp_spoof | block | 통과 | 1 | 1.38 | 1.43 | - | data/runs/20261227-224600-mixed_arp_spoof |

통과 3 / 3
## (all × 1)

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| arp_spoof | block | 통과 | 1 | 1.45 | 1.65 | - | data/runs/20261227-224732-arp_spoof |
| mac_flood | block | 통과 | 2 | 2.41 | 2.46 | - | data/runs/20261227-224828-mac_flood |
| dhcp_starve | block | 통과 | 3 | 1.38 | 2.46 | - | data/runs/20261227-224914-dhcp_starve |
| dhcp_rogue | block | 통과 | 1 | 1.40 | 1.46 | - | data/runs/20261227-225009-dhcp_rogue |
| port_scan | block | 통과 | 1 | 1.44 | 1.61 | - | data/runs/20261227-225106-port_scan |
| syn_flood | block | 통과 | 1 | 5.55 | 5.60 | - | data/runs/20261227-225131-syn_flood |
| port_scan_slow | block | 통과 | 1 | 22.40 | 22.48 | - | data/runs/20261227-225217-port_scan_slow |
| mac_flood_slow | block | 통과 | 6 | 5.36 | 5.48 | - | data/runs/20261227-225344-mac_flood_slow |

통과 8 / 8
## (web × 1)

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| dns_spoof | block | 통과 | 1 | 1.38 | 1.51 | - | data/runs/20261227-225509-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 1.40 | 1.45 | - | data/runs/20261227-225605-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 1.39 | 1.59 | - | data/runs/20261227-225732-http_flood |
| http_flood_slow | block | 통과 | 1 | 5.37 | 5.51 | - | data/runs/20261227-225818-http_flood_slow |

통과 4 / 4
## (slow × 1)

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| arp_spoof_slow | block | 통과 | 1 | 1.64 | 1.81 | - | data/runs/20261227-225944-arp_spoof_slow |
| mac_flood_slow | block | 통과 | 6 | 5.42 | 5.43 | - | data/runs/20261227-230110-mac_flood_slow |
| dhcp_starve_slow | ai | 통과 | 6 | 3.57 | 8.68 | - | data/runs/20261227-230238-dhcp_starve_slow |
| dhcp_rogue_slow | block | 통과 | 1 | 1.46 | 1.59 | - | data/runs/20261227-230404-dhcp_rogue_slow |
| port_scan_slow | block | 통과 | 1 | 22.40 | 22.45 | - | data/runs/20261227-230530-port_scan_slow |
| syn_flood_slow | block | 통과 | 1 | 5.46 | 5.66 | - | data/runs/20261227-230656-syn_flood_slow |

통과 6 / 6
## (join × 1)

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| dhcp_join_3 | quiet | 통과 | 0 | - | - | - | data/runs/20261227-230823-dhcp_join_3 |
| dhcp_join_6 | quiet | 통과 | 1 | - | - | 경보 1건(차단 없음) | data/runs/20261227-230920-dhcp_join_6 |
| dhcp_join_10 | quiet | 통과 | 2 | - | - | 경보 2건(차단 없음) | data/runs/20261227-231016-dhcp_join_10 |

통과 3 / 3
## (alternate × 1)

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| arp_spoof_h5 | block | 통과 | 1 | 1.39 | 1.40 | - | data/runs/20261227-231111-arp_spoof_h5 |
| dhcp_starve_h5 | block | 통과 | 3 | 1.43 | 2.24 | - | data/runs/20261227-231207-dhcp_starve_h5 |

통과 2 / 2
## (ai × 3) — 모델 rf_w15_ctx_unseen (느린 공격·섞인 공격을 학습하지 않음)

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| dhcp_starve_slow | ai | 통과 | 1 | 3.58 | 8.58 | - | data/runs/20261227-231314-dhcp_starve_slow |
| dhcp_starve_slow | ai | 통과 | 1 | 3.48 | 8.56 | - | data/runs/20261227-231441-dhcp_starve_slow |
| dhcp_starve_slow | ai | 통과 | 1 | 3.48 | 8.63 | - | data/runs/20261227-231608-dhcp_starve_slow |

통과 3 / 3
