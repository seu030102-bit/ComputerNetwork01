# 처음 보는 공격 알림 평가 (2026-12-27)

기준은 13주차 학습·검증 실험의 정상 창과 정상 DHCP 접속 실험 8회로 만들었다(`model/normal_range.json`). 아래 실험은 기준을 만들거나
여유 배수를 고르는 데 쓰지 않았다. 규칙과 AI 경보가 없다고 치고(`--ignore-alerts`) 셌다.

## 13주차 평가 실험 45회

| 시나리오 | 실험 | 이상을 알린 실험 | 첫 이상까지 중앙값(s) | 평상시 알림 |
|---|---:|---:|---:|---:|
| arp_spoof | 3 | 3 | 1.2 | 0 |
| arp_spoof_slow | 3 | 3 | 1.3 | 0 |
| dhcp_rogue | 3 | 0 | — | 0 |
| dhcp_starve | 3 | 3 | 2.3 | 0 |
| dhcp_starve_slow | 3 | 0 | — | 0 |
| mac_flood | 3 | 3 | 1.1 | 0 |
| mac_flood_slow | 3 | 3 | 2.1 | 0 |
| mixed_arp_spoof | 3 | 3 | 1.2 | 0 |
| mixed_attack | 3 | 3 | 4.2 | 0 |
| mixed_syn_flood | 3 | 3 | 1.2 | 0 |
| port_scan | 3 | 3 | 1.1 | 0 |
| port_scan_slow | 3 | 0 | — | 0 |
| syn_flood | 3 | 3 | 1.3 | 0 |
| syn_flood_slow | 3 | 3 | 1.1 | 0 |
| normal | 3 | — | — | 0 |
| **합계** | 45 | 33/42 | | 0 (평상시 36분) |

## 나중에 추가한 공격 (AI가 배운 적 없음)

| 시나리오 | 실험 | 이상을 알린 실험 | 첫 이상까지 중앙값(s) | 평상시 알림 |
|---|---:|---:|---:|---:|
| dns_spoof | 5 | 5 | 1.2 | 0 |
| dns_spoof_slow | 2 | 2 | 1.1 | 0 |
| http_flood | 5 | 5 | 1.2 | 0 |
| http_flood_slow | 3 | 3 | 19.1 | 0 |
| multi_dns_http | 4 | 4 | 1.0 | 0 |
| **합계** | 19 | 19/19 | | 0 (평상시 3분) |
