# w14 실험 보고서 요약

- 주차: w14
- 실험 수: 146
- 맞은 경보 인정 여유(GRACE): 5초

## 공격별 탐지 성능

| 공격 | 탐지기 | 탐지율 | 평균 탐지 시간(s) | 평균 대응 시간(s) | 정상구간 오탐 |
|------|--------|--------|-----------------|-----------------|-------------|
| arp_spoof | rule | 10/10 (100%) | 1.19 | - | 0 |
| arp_spoof | ai | 10/10 (100%) | 1.19 | - | 0 |
| arp_spoof | hybrid | 10/10 (100%) | 1.19 | - | 0 |
| mac_flood | rule | 10/10 (100%) | 1.67 | - | 0 |
| mac_flood | ai | 10/10 (100%) | 1.17 | - | 0 |
| mac_flood | hybrid | 10/10 (100%) | 1.17 | - | 0 |
| dhcp_starve | rule | 10/10 (100%) | 1.31 | - | 0 |
| dhcp_starve | ai | 10/10 (100%) | 1.21 | - | 0 |
| dhcp_starve | hybrid | 10/10 (100%) | 1.21 | - | 0 |
| dhcp_rogue | rule | 10/10 (100%) | 1.08 | - | 0 |
| dhcp_rogue | ai | 10/10 (100%) | 1.08 | - | 0 |
| dhcp_rogue | hybrid | 10/10 (100%) | 1.08 | - | 0 |
| port_scan | rule | 10/10 (100%) | 0.65 | - | 0 |
| port_scan | ai | 10/10 (100%) | 1.35 | - | 0 |
| port_scan | hybrid | 10/10 (100%) | 0.65 | - | 0 |
| syn_flood | rule | 10/10 (100%) | 1.60 | - | 0 |
| syn_flood | ai | 10/10 (100%) | 1.30 | - | 0 |
| syn_flood | hybrid | 10/10 (100%) | 1.30 | - | 0 |
| arp_spoof_slow | rule | 10/10 (100%) | 1.23 | - | 0 |
| arp_spoof_slow | ai | 10/10 (100%) | 1.23 | - | 0 |
| arp_spoof_slow | hybrid | 10/10 (100%) | 1.23 | - | 0 |
| mac_flood_slow | rule | 0/10 (0%) | - | - | 0 |
| mac_flood_slow | ai | 10/10 (100%) | 1.32 | - | 0 |
| mac_flood_slow | hybrid | 10/10 (100%) | 1.32 | - | 0 |
| dhcp_starve_slow | rule | 0/10 (0%) | - | - | 0 |
| dhcp_starve_slow | ai | 10/10 (100%) | 1.21 | - | 0 |
| dhcp_starve_slow | hybrid | 10/10 (100%) | 1.21 | - | 0 |
| port_scan_slow | rule | 0/10 (0%) | - | - | 0 |
| port_scan_slow | ai | 0/10 (0%) | - | - | 0 |
| port_scan_slow | hybrid | 0/10 (0%) | - | - | 0 |
| syn_flood_slow | rule | 10/10 (100%) | 6.60 | - | 0 |
| syn_flood_slow | ai | 10/10 (100%) | 3.60 | - | 0 |
| syn_flood_slow | hybrid | 10/10 (100%) | 3.60 | - | 0 |
| mixed_attack | rule | 0/10 (0%) | - | - | 0 |
| mixed_attack | ai | 0/10 (0%) | - | - | 0 |
| mixed_attack | hybrid | 0/10 (0%) | - | - | 0 |
| mixed_arp_spoof | rule | 10/10 (100%) | 1.15 | - | 0 |
| mixed_arp_spoof | ai | 10/10 (100%) | 6.25 | - | 0 |
| mixed_arp_spoof | hybrid | 10/10 (100%) | 1.15 | - | 0 |
| mixed_syn_flood | rule | 10/10 (100%) | 5.22 | - | 0 |
| mixed_syn_flood | ai | 5/10 (50%) | 33.69 | - | 0 |
| mixed_syn_flood | hybrid | 10/10 (100%) | 5.22 | - | 0 |
| normal | rule | - | - | - | 0 |
| normal | ai | - | - | - | 0 |
| normal | hybrid | - | - | - | 0 |

## 실험별 결과

| 실험 | 공격 | 탐지기 | 탐지 | TP | FP | 탐지시간(s) | 정상구간오탐 |
|------|------|--------|------|----|----|------------|------------|
| 20261201-133010-arp_ | arp_spoof | ai | 1/1 | 4 | 0 | 1.18 | 0 |
| 20261201-133010-arp_ | arp_spoof | hybrid | 1/1 | 4 | 0 | 1.18 | 0 |
| 20261201-133010-arp_ | arp_spoof | rule | 1/1 | 4 | 0 | 1.18 | 0 |
| 20261201-133108-mac_ | mac_flood | ai | 1/1 | 3 | 0 | 1.32 | 0 |
| 20261201-133108-mac_ | mac_flood | hybrid | 1/1 | 3 | 0 | 1.32 | 0 |
| 20261201-133108-mac_ | mac_flood | rule | 1/1 | 2 | 0 | 3.32 | 0 |
| 20261201-133155-dhcp | dhcp_starve | ai | 1/1 | 4 | 0 | 1.04 | 0 |
| 20261201-133155-dhcp | dhcp_starve | hybrid | 1/1 | 4 | 0 | 1.04 | 0 |
| 20261201-133155-dhcp | dhcp_starve | rule | 1/1 | 4 | 0 | 1.04 | 0 |
| 20261201-133255-dhcp | dhcp_rogue | ai | 1/1 | 4 | 0 | 0.97 | 0 |
| 20261201-133255-dhcp | dhcp_rogue | hybrid | 1/1 | 4 | 0 | 0.97 | 0 |
| 20261201-133255-dhcp | dhcp_rogue | rule | 1/1 | 4 | 0 | 0.97 | 0 |
| 20261201-133356-port | port_scan | ai | 1/1 | 1 | 0 | 1.16 | 0 |
| 20261201-133356-port | port_scan | hybrid | 1/1 | 1 | 0 | 1.16 | 0 |
| 20261201-133356-port | port_scan | rule | 1/1 | 1 | 0 | 1.16 | 0 |
| 20261201-133424-syn_ | syn_flood | ai | 1/1 | 3 | 0 | 1.27 | 0 |
| 20261201-133424-syn_ | syn_flood | hybrid | 1/1 | 3 | 0 | 1.27 | 0 |
| 20261201-133424-syn_ | syn_flood | rule | 1/1 | 3 | 0 | 1.27 | 0 |
| 20261201-133511-arp_ | arp_spoof | ai | 1/1 | 6 | 0 | 1.00 | 0 |
| 20261201-133511-arp_ | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.00 | 0 |
| 20261201-133511-arp_ | arp_spoof | rule | 1/1 | 6 | 0 | 1.00 | 0 |
| 20261201-133643-mac_ | mac_flood | ai | 1/1 | 7 | 0 | 1.12 | 0 |
| 20261201-133643-mac_ | mac_flood | hybrid | 1/1 | 7 | 0 | 1.12 | 0 |
| 20261201-133643-mac_ | mac_flood | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-133814-dhcp | dhcp_starve | ai | 1/1 | 7 | 4 | 1.43 | 0 |
| 20261201-133814-dhcp | dhcp_starve | hybrid | 1/1 | 7 | 4 | 1.43 | 0 |
| 20261201-133814-dhcp | dhcp_starve | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-133944-port | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-133944-port | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-133944-port | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-134115-syn_ | syn_flood | ai | 1/1 | 7 | 0 | 3.06 | 0 |
| 20261201-134115-syn_ | syn_flood | hybrid | 1/1 | 7 | 0 | 3.06 | 0 |
| 20261201-134115-syn_ | syn_flood | rule | 1/1 | 6 | 0 | 8.06 | 0 |
| 20261201-134246-mixe | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-134246-mixe | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-134246-mixe | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-134418-mixe | arp_spoof | ai | 1/1 | 6 | 0 | 6.20 | 0 |
| 20261201-134418-mixe | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.20 | 0 |
| 20261201-134418-mixe | arp_spoof | rule | 1/1 | 6 | 0 | 1.20 | 0 |
| 20261201-134548-mixe | syn_flood | ai | 1/1 | 1 | 0 | 12.94 | 0 |
| 20261201-134548-mixe | syn_flood | hybrid | 1/1 | 6 | 0 | 7.94 | 0 |
| 20261201-134548-mixe | syn_flood | rule | 1/1 | 6 | 0 | 7.94 | 0 |
| 20261201-134720-arp_ | arp_spoof | ai | 1/1 | 4 | 0 | 1.19 | 0 |
| 20261201-134720-arp_ | arp_spoof | hybrid | 1/1 | 4 | 0 | 1.19 | 0 |
| 20261201-134720-arp_ | arp_spoof | rule | 1/1 | 4 | 0 | 1.19 | 0 |
| 20261201-134817-mac_ | mac_flood | ai | 1/1 | 3 | 0 | 1.24 | 0 |
| 20261201-134817-mac_ | mac_flood | hybrid | 1/1 | 3 | 0 | 1.24 | 0 |
| 20261201-134817-mac_ | mac_flood | rule | 1/1 | 2 | 0 | 1.24 | 0 |
| 20261201-134906-dhcp | dhcp_starve | ai | 1/1 | 4 | 0 | 1.21 | 0 |
| 20261201-134906-dhcp | dhcp_starve | hybrid | 1/1 | 4 | 0 | 1.21 | 0 |
| 20261201-134906-dhcp | dhcp_starve | rule | 1/1 | 3 | 0 | 1.21 | 0 |
| 20261201-135006-dhcp | dhcp_rogue | ai | 1/1 | 3 | 0 | 1.12 | 0 |
| 20261201-135006-dhcp | dhcp_rogue | hybrid | 1/1 | 3 | 0 | 1.12 | 0 |
| 20261201-135006-dhcp | dhcp_rogue | rule | 1/1 | 3 | 0 | 1.12 | 0 |
| 20261201-135105-port | port_scan | ai | 1/1 | 1 | 1 | 1.32 | 0 |
| 20261201-135105-port | port_scan | hybrid | 1/1 | 1 | 1 | 0.32 | 0 |
| 20261201-135105-port | port_scan | rule | 1/1 | 1 | 0 | 0.32 | 0 |
| 20261201-135133-syn_ | syn_flood | ai | 1/1 | 3 | 0 | 1.40 | 0 |
| 20261201-135133-syn_ | syn_flood | hybrid | 1/1 | 3 | 0 | 1.40 | 0 |
| 20261201-135133-syn_ | syn_flood | rule | 1/1 | 3 | 0 | 1.40 | 0 |
| 20261201-135222-arp_ | arp_spoof | ai | 1/1 | 6 | 0 | 1.05 | 0 |
| 20261201-135222-arp_ | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.05 | 0 |
| 20261201-135222-arp_ | arp_spoof | rule | 1/1 | 6 | 0 | 1.05 | 0 |
| 20261201-135353-mac_ | mac_flood | ai | 1/1 | 7 | 0 | 1.47 | 0 |
| 20261201-135353-mac_ | mac_flood | hybrid | 1/1 | 7 | 0 | 1.47 | 0 |
| 20261201-135353-mac_ | mac_flood | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-135522-dhcp | dhcp_starve | ai | 1/1 | 7 | 3 | 1.21 | 0 |
| 20261201-135522-dhcp | dhcp_starve | hybrid | 1/1 | 7 | 3 | 1.21 | 0 |
| 20261201-135522-dhcp | dhcp_starve | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-135653-port | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-135653-port | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-135653-port | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-135823-syn_ | syn_flood | ai | 1/1 | 6 | 0 | 4.63 | 0 |
| 20261201-135823-syn_ | syn_flood | hybrid | 1/1 | 6 | 0 | 4.63 | 0 |
| 20261201-135823-syn_ | syn_flood | rule | 1/1 | 6 | 0 | 4.63 | 0 |
| 20261201-135953-mixe | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-135953-mixe | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-135953-mixe | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-140124-mixe | arp_spoof | ai | 1/1 | 6 | 0 | 7.13 | 0 |
| 20261201-140124-mixe | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.13 | 0 |
| 20261201-140124-mixe | arp_spoof | rule | 1/1 | 6 | 0 | 1.13 | 0 |
| 20261201-140253-mixe | syn_flood | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-140253-mixe | syn_flood | hybrid | 1/1 | 6 | 0 | 4.37 | 0 |
| 20261201-140253-mixe | syn_flood | rule | 1/1 | 6 | 0 | 4.37 | 0 |
| 20261201-140426-arp_ | arp_spoof | ai | 1/1 | 4 | 0 | 1.03 | 0 |
| 20261201-140426-arp_ | arp_spoof | hybrid | 1/1 | 4 | 0 | 1.03 | 0 |
| 20261201-140426-arp_ | arp_spoof | rule | 1/1 | 4 | 0 | 1.03 | 0 |
| 20261201-140524-mac_ | mac_flood | ai | 1/1 | 3 | 0 | 1.23 | 0 |
| 20261201-140524-mac_ | mac_flood | hybrid | 1/1 | 3 | 0 | 1.23 | 0 |
| 20261201-140524-mac_ | mac_flood | rule | 1/1 | 2 | 0 | 1.23 | 0 |
| 20261201-140611-dhcp | dhcp_starve | ai | 1/1 | 4 | 0 | 1.11 | 0 |
| 20261201-140611-dhcp | dhcp_starve | hybrid | 1/1 | 4 | 0 | 1.11 | 0 |
| 20261201-140611-dhcp | dhcp_starve | rule | 1/1 | 4 | 0 | 1.11 | 0 |
| 20261201-140710-dhcp | dhcp_rogue | ai | 1/1 | 3 | 0 | 1.20 | 0 |
| 20261201-140710-dhcp | dhcp_rogue | hybrid | 1/1 | 3 | 0 | 1.20 | 0 |
| 20261201-140710-dhcp | dhcp_rogue | rule | 1/1 | 3 | 0 | 1.20 | 0 |
| 20261201-140809-port | port_scan | ai | 1/1 | 1 | 1 | 3.34 | 0 |
| 20261201-140809-port | port_scan | hybrid | 1/1 | 1 | 1 | 0.34 | 0 |
| 20261201-140809-port | port_scan | rule | 1/1 | 1 | 0 | 0.34 | 0 |
| 20261201-140837-syn_ | syn_flood | ai | 1/1 | 3 | 0 | 1.12 | 0 |
| 20261201-140837-syn_ | syn_flood | hybrid | 1/1 | 3 | 0 | 1.12 | 0 |
| 20261201-140837-syn_ | syn_flood | rule | 1/1 | 3 | 0 | 1.12 | 0 |
| 20261201-140924-arp_ | arp_spoof | ai | 1/1 | 6 | 0 | 1.25 | 0 |
| 20261201-140924-arp_ | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.25 | 0 |
| 20261201-140924-arp_ | arp_spoof | rule | 1/1 | 6 | 0 | 1.25 | 0 |
| 20261201-141055-mac_ | mac_flood | ai | 1/1 | 7 | 0 | 1.37 | 0 |
| 20261201-141055-mac_ | mac_flood | hybrid | 1/1 | 7 | 0 | 1.37 | 0 |
| 20261201-141055-mac_ | mac_flood | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-141227-dhcp | dhcp_starve | ai | 1/1 | 7 | 4 | 1.08 | 0 |
| 20261201-141227-dhcp | dhcp_starve | hybrid | 1/1 | 7 | 4 | 1.08 | 0 |
| 20261201-141227-dhcp | dhcp_starve | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-141357-port | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-141357-port | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-141357-port | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-141527-syn_ | syn_flood | ai | 1/1 | 7 | 0 | 3.58 | 0 |
| 20261201-141527-syn_ | syn_flood | hybrid | 1/1 | 7 | 0 | 3.58 | 0 |
| 20261201-141527-syn_ | syn_flood | rule | 1/1 | 6 | 0 | 3.58 | 0 |
| 20261201-141657-mixe | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-141657-mixe | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-141657-mixe | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-141828-mixe | arp_spoof | ai | 1/1 | 6 | 0 | 6.05 | 0 |
| 20261201-141828-mixe | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.05 | 0 |
| 20261201-141828-mixe | arp_spoof | rule | 1/1 | 6 | 0 | 1.05 | 0 |
| 20261201-141959-mixe | syn_flood | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-141959-mixe | syn_flood | hybrid | 1/1 | 6 | 0 | 4.05 | 0 |
| 20261201-141959-mixe | syn_flood | rule | 1/1 | 6 | 0 | 4.05 | 0 |
| 20261201-142130-arp_ | arp_spoof | ai | 1/1 | 4 | 0 | 1.23 | 0 |
| 20261201-142130-arp_ | arp_spoof | hybrid | 1/1 | 4 | 0 | 1.23 | 0 |
| 20261201-142130-arp_ | arp_spoof | rule | 1/1 | 4 | 0 | 1.23 | 0 |
| 20261201-142228-mac_ | mac_flood | ai | 1/1 | 3 | 0 | 1.26 | 0 |
| 20261201-142228-mac_ | mac_flood | hybrid | 1/1 | 3 | 0 | 1.26 | 0 |
| 20261201-142228-mac_ | mac_flood | rule | 1/1 | 2 | 0 | 1.26 | 0 |
| 20261201-142315-dhcp | dhcp_starve | ai | 1/1 | 4 | 1 | 1.18 | 0 |
| 20261201-142315-dhcp | dhcp_starve | hybrid | 1/1 | 4 | 1 | 1.18 | 0 |
| 20261201-142315-dhcp | dhcp_starve | rule | 1/1 | 4 | 0 | 1.18 | 0 |
| 20261201-142416-dhcp | dhcp_rogue | ai | 1/1 | 4 | 0 | 0.67 | 0 |
| 20261201-142416-dhcp | dhcp_rogue | hybrid | 1/1 | 4 | 0 | 0.67 | 0 |
| 20261201-142416-dhcp | dhcp_rogue | rule | 1/1 | 4 | 0 | 0.67 | 0 |
| 20261201-142516-port | port_scan | ai | 1/1 | 1 | 0 | 1.12 | 0 |
| 20261201-142516-port | port_scan | hybrid | 1/1 | 1 | 0 | 1.12 | 0 |
| 20261201-142516-port | port_scan | rule | 1/1 | 1 | 0 | 1.12 | 0 |
| 20261201-142544-syn_ | syn_flood | ai | 1/1 | 3 | 0 | 1.13 | 0 |
| 20261201-142544-syn_ | syn_flood | hybrid | 1/1 | 3 | 0 | 1.13 | 0 |
| 20261201-142544-syn_ | syn_flood | rule | 1/1 | 3 | 0 | 1.13 | 0 |
| 20261201-142632-arp_ | arp_spoof | ai | 1/1 | 6 | 0 | 1.34 | 0 |
| 20261201-142632-arp_ | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.34 | 0 |
| 20261201-142632-arp_ | arp_spoof | rule | 1/1 | 6 | 0 | 1.34 | 0 |
| 20261201-142802-mac_ | mac_flood | ai | 1/1 | 7 | 0 | 2.35 | 0 |
| 20261201-142802-mac_ | mac_flood | hybrid | 1/1 | 7 | 0 | 2.35 | 0 |
| 20261201-142802-mac_ | mac_flood | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-142932-dhcp | dhcp_starve | ai | 1/1 | 7 | 4 | 1.26 | 0 |
| 20261201-142932-dhcp | dhcp_starve | hybrid | 1/1 | 7 | 4 | 1.26 | 0 |
| 20261201-142932-dhcp | dhcp_starve | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-143102-port | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-143102-port | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-143102-port | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-143233-syn_ | syn_flood | ai | 1/1 | 7 | 0 | 2.99 | 0 |
| 20261201-143233-syn_ | syn_flood | hybrid | 1/1 | 7 | 0 | 2.99 | 0 |
| 20261201-143233-syn_ | syn_flood | rule | 1/1 | 6 | 0 | 7.99 | 0 |
| 20261201-143404-mixe | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-143404-mixe | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-143404-mixe | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-143538-mixe | arp_spoof | ai | 1/1 | 6 | 0 | 6.09 | 0 |
| 20261201-143538-mixe | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.09 | 0 |
| 20261201-143538-mixe | arp_spoof | rule | 1/1 | 6 | 0 | 1.09 | 0 |
| 20261201-143709-mixe | syn_flood | ai | 1/1 | 1 | 0 | 14.09 | 0 |
| 20261201-143709-mixe | syn_flood | hybrid | 1/1 | 6 | 0 | 4.09 | 0 |
| 20261201-143709-mixe | syn_flood | rule | 1/1 | 6 | 0 | 4.09 | 0 |
| 20261201-143842-arp_ | arp_spoof | ai | 1/1 | 4 | 0 | 1.29 | 0 |
| 20261201-143842-arp_ | arp_spoof | hybrid | 1/1 | 4 | 0 | 1.29 | 0 |
| 20261201-143842-arp_ | arp_spoof | rule | 1/1 | 4 | 0 | 1.29 | 0 |
| 20261201-143940-mac_ | mac_flood | ai | 1/1 | 3 | 0 | 1.24 | 0 |
| 20261201-143940-mac_ | mac_flood | hybrid | 1/1 | 3 | 0 | 1.24 | 0 |
| 20261201-143940-mac_ | mac_flood | rule | 1/1 | 2 | 0 | 1.24 | 0 |
| 20261201-144027-dhcp | dhcp_starve | ai | 1/1 | 4 | 0 | 1.20 | 0 |
| 20261201-144027-dhcp | dhcp_starve | hybrid | 1/1 | 4 | 0 | 1.20 | 0 |
| 20261201-144027-dhcp | dhcp_starve | rule | 1/1 | 4 | 0 | 1.20 | 0 |
| 20261201-144128-dhcp | dhcp_rogue | ai | 1/1 | 4 | 0 | 1.04 | 0 |
| 20261201-144128-dhcp | dhcp_rogue | hybrid | 1/1 | 4 | 0 | 1.04 | 0 |
| 20261201-144128-dhcp | dhcp_rogue | rule | 1/1 | 4 | 0 | 1.04 | 0 |
| 20261201-144228-port | port_scan | ai | 1/1 | 1 | 1 | 1.25 | 0 |
| 20261201-144228-port | port_scan | hybrid | 1/1 | 1 | 1 | 0.25 | 0 |
| 20261201-144228-port | port_scan | rule | 1/1 | 1 | 0 | 0.25 | 0 |
| 20261201-144256-syn_ | syn_flood | ai | 1/1 | 3 | 0 | 1.21 | 0 |
| 20261201-144256-syn_ | syn_flood | hybrid | 1/1 | 3 | 0 | 1.21 | 0 |
| 20261201-144256-syn_ | syn_flood | rule | 1/1 | 3 | 0 | 2.21 | 0 |
| 20261201-144342-arp_ | arp_spoof | ai | 1/1 | 6 | 0 | 1.26 | 0 |
| 20261201-144342-arp_ | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.26 | 0 |
| 20261201-144342-arp_ | arp_spoof | rule | 1/1 | 6 | 0 | 1.26 | 0 |
| 20261201-144514-mac_ | mac_flood | ai | 1/1 | 7 | 0 | 1.09 | 0 |
| 20261201-144514-mac_ | mac_flood | hybrid | 1/1 | 7 | 0 | 1.09 | 0 |
| 20261201-144514-mac_ | mac_flood | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-144645-dhcp | dhcp_starve | ai | 1/1 | 7 | 4 | 1.22 | 0 |
| 20261201-144645-dhcp | dhcp_starve | hybrid | 1/1 | 7 | 4 | 1.22 | 0 |
| 20261201-144645-dhcp | dhcp_starve | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-144814-port | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-144814-port | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-144814-port | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-144945-syn_ | syn_flood | ai | 1/1 | 7 | 0 | 3.18 | 0 |
| 20261201-144945-syn_ | syn_flood | hybrid | 1/1 | 7 | 0 | 3.18 | 0 |
| 20261201-144945-syn_ | syn_flood | rule | 1/1 | 6 | 0 | 8.18 | 0 |
| 20261201-145117-mixe | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-145117-mixe | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-145117-mixe | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-145246-mixe | arp_spoof | ai | 1/1 | 6 | 0 | 6.08 | 0 |
| 20261201-145246-mixe | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.08 | 0 |
| 20261201-145246-mixe | arp_spoof | rule | 1/1 | 6 | 0 | 1.08 | 0 |
| 20261201-145418-mixe | syn_flood | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-145418-mixe | syn_flood | hybrid | 1/1 | 6 | 0 | 7.89 | 0 |
| 20261201-145418-mixe | syn_flood | rule | 1/1 | 6 | 0 | 7.89 | 0 |
| 20261201-145551-arp_ | arp_spoof | ai | 1/1 | 4 | 0 | 1.10 | 0 |
| 20261201-145551-arp_ | arp_spoof | hybrid | 1/1 | 4 | 0 | 1.10 | 0 |
| 20261201-145551-arp_ | arp_spoof | rule | 1/1 | 4 | 0 | 1.10 | 0 |
| 20261201-145649-mac_ | mac_flood | ai | 1/1 | 3 | 0 | 1.14 | 0 |
| 20261201-145649-mac_ | mac_flood | hybrid | 1/1 | 3 | 0 | 1.14 | 0 |
| 20261201-145649-mac_ | mac_flood | rule | 1/1 | 2 | 0 | 1.14 | 0 |
| 20261201-145736-dhcp | dhcp_starve | ai | 1/1 | 4 | 1 | 0.95 | 0 |
| 20261201-145736-dhcp | dhcp_starve | hybrid | 1/1 | 4 | 1 | 0.95 | 0 |
| 20261201-145736-dhcp | dhcp_starve | rule | 1/1 | 3 | 0 | 1.95 | 0 |
| 20261201-145837-dhcp | dhcp_rogue | ai | 1/1 | 3 | 0 | 1.19 | 0 |
| 20261201-145837-dhcp | dhcp_rogue | hybrid | 1/1 | 3 | 0 | 1.19 | 0 |
| 20261201-145837-dhcp | dhcp_rogue | rule | 1/1 | 3 | 0 | 1.19 | 0 |
| 20261201-145937-port | port_scan | ai | 1/1 | 1 | 1 | 1.20 | 0 |
| 20261201-145937-port | port_scan | hybrid | 1/1 | 1 | 1 | 0.20 | 0 |
| 20261201-145937-port | port_scan | rule | 1/1 | 1 | 0 | 0.20 | 0 |
| 20261201-150004-syn_ | syn_flood | ai | 1/1 | 3 | 0 | 1.09 | 0 |
| 20261201-150004-syn_ | syn_flood | hybrid | 1/1 | 3 | 0 | 1.09 | 0 |
| 20261201-150004-syn_ | syn_flood | rule | 1/1 | 3 | 0 | 2.09 | 0 |
| 20261201-150052-arp_ | arp_spoof | ai | 1/1 | 6 | 0 | 1.14 | 0 |
| 20261201-150052-arp_ | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.14 | 0 |
| 20261201-150052-arp_ | arp_spoof | rule | 1/1 | 6 | 0 | 1.14 | 0 |
| 20261201-150224-mac_ | mac_flood | ai | 1/1 | 7 | 0 | 1.03 | 0 |
| 20261201-150224-mac_ | mac_flood | hybrid | 1/1 | 7 | 0 | 1.03 | 0 |
| 20261201-150224-mac_ | mac_flood | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-150353-dhcp | dhcp_starve | ai | 1/1 | 7 | 4 | 1.23 | 0 |
| 20261201-150353-dhcp | dhcp_starve | hybrid | 1/1 | 7 | 4 | 1.23 | 0 |
| 20261201-150353-dhcp | dhcp_starve | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-150523-port | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-150523-port | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-150523-port | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-150654-syn_ | syn_flood | ai | 1/1 | 7 | 0 | 4.11 | 0 |
| 20261201-150654-syn_ | syn_flood | hybrid | 1/1 | 7 | 0 | 4.11 | 0 |
| 20261201-150654-syn_ | syn_flood | rule | 1/1 | 6 | 0 | 4.11 | 0 |
| 20261201-150823-mixe | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-150823-mixe | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-150823-mixe | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-150953-mixe | arp_spoof | ai | 1/1 | 6 | 0 | 6.07 | 0 |
| 20261201-150953-mixe | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.07 | 0 |
| 20261201-150953-mixe | arp_spoof | rule | 1/1 | 6 | 0 | 1.07 | 0 |
| 20261201-151123-mixe | syn_flood | ai | 1/1 | 1 | 0 | 64.02 | 0 |
| 20261201-151123-mixe | syn_flood | hybrid | 1/1 | 7 | 0 | 4.02 | 0 |
| 20261201-151123-mixe | syn_flood | rule | 1/1 | 6 | 0 | 4.02 | 0 |
| 20261201-151254-arp_ | arp_spoof | ai | 1/1 | 4 | 0 | 1.38 | 0 |
| 20261201-151254-arp_ | arp_spoof | hybrid | 1/1 | 4 | 0 | 1.38 | 0 |
| 20261201-151254-arp_ | arp_spoof | rule | 1/1 | 4 | 0 | 1.38 | 0 |
| 20261201-152455-mac_ | mac_flood | ai | 1/1 | 3 | 0 | 1.08 | 0 |
| 20261201-152455-mac_ | mac_flood | hybrid | 1/1 | 3 | 0 | 1.08 | 0 |
| 20261201-152455-mac_ | mac_flood | rule | 1/1 | 2 | 0 | 2.08 | 0 |
| 20261201-152539-dhcp | dhcp_starve | ai | 1/1 | 4 | 0 | 1.26 | 0 |
| 20261201-152539-dhcp | dhcp_starve | hybrid | 1/1 | 4 | 0 | 1.26 | 0 |
| 20261201-152539-dhcp | dhcp_starve | rule | 1/1 | 3 | 0 | 1.26 | 0 |
| 20261201-152639-dhcp | dhcp_rogue | ai | 1/1 | 3 | 0 | 1.11 | 0 |
| 20261201-152639-dhcp | dhcp_rogue | hybrid | 1/1 | 3 | 0 | 1.11 | 0 |
| 20261201-152639-dhcp | dhcp_rogue | rule | 1/1 | 3 | 0 | 1.11 | 0 |
| 20261201-152737-port | port_scan | ai | 1/1 | 1 | 1 | 0.48 | 0 |
| 20261201-152737-port | port_scan | hybrid | 1/1 | 1 | 1 | 0.48 | 0 |
| 20261201-152737-port | port_scan | rule | 1/1 | 1 | 0 | 0.48 | 0 |
| 20261201-152805-syn_ | syn_flood | ai | 1/1 | 3 | 0 | 1.06 | 0 |
| 20261201-152805-syn_ | syn_flood | hybrid | 1/1 | 3 | 0 | 1.06 | 0 |
| 20261201-152805-syn_ | syn_flood | rule | 1/1 | 3 | 0 | 2.06 | 0 |
| 20261201-152854-arp_ | arp_spoof | ai | 1/1 | 6 | 0 | 1.61 | 0 |
| 20261201-152854-arp_ | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.61 | 0 |
| 20261201-152854-arp_ | arp_spoof | rule | 1/1 | 6 | 0 | 1.61 | 0 |
| 20261201-153025-mac_ | mac_flood | ai | 1/1 | 7 | 0 | 1.31 | 0 |
| 20261201-153025-mac_ | mac_flood | hybrid | 1/1 | 7 | 0 | 1.31 | 0 |
| 20261201-153025-mac_ | mac_flood | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-153156-dhcp | dhcp_starve | ai | 1/1 | 7 | 3 | 1.17 | 0 |
| 20261201-153156-dhcp | dhcp_starve | hybrid | 1/1 | 7 | 3 | 1.17 | 0 |
| 20261201-153156-dhcp | dhcp_starve | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-153325-port | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-153325-port | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-153325-port | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-153456-syn_ | syn_flood | ai | 1/1 | 7 | 0 | 3.27 | 0 |
| 20261201-153456-syn_ | syn_flood | hybrid | 1/1 | 7 | 0 | 3.27 | 0 |
| 20261201-153456-syn_ | syn_flood | rule | 1/1 | 6 | 0 | 8.27 | 0 |
| 20261201-153626-mixe | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-153626-mixe | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-153626-mixe | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-153757-mixe | arp_spoof | ai | 1/1 | 6 | 0 | 6.08 | 0 |
| 20261201-153757-mixe | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.08 | 0 |
| 20261201-153757-mixe | arp_spoof | rule | 1/1 | 6 | 0 | 1.08 | 0 |
| 20261201-153927-mixe | syn_flood | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-153927-mixe | syn_flood | hybrid | 1/1 | 6 | 0 | 4.05 | 0 |
| 20261201-153927-mixe | syn_flood | rule | 1/1 | 6 | 0 | 4.05 | 0 |
| 20261201-154058-mac_ | mac_flood | ai | 1/1 | 3 | 0 | 0.95 | 0 |
| 20261201-154058-mac_ | mac_flood | hybrid | 1/1 | 3 | 0 | 0.95 | 0 |
| 20261201-154058-mac_ | mac_flood | rule | 1/1 | 2 | 0 | 1.95 | 0 |
| 20261201-154147-dhcp | dhcp_starve | ai | 1/1 | 4 | 1 | 1.49 | 0 |
| 20261201-154147-dhcp | dhcp_starve | hybrid | 1/1 | 4 | 1 | 1.49 | 0 |
| 20261201-154147-dhcp | dhcp_starve | rule | 1/1 | 3 | 0 | 1.49 | 0 |
| 20261201-154246-dhcp | dhcp_rogue | ai | 1/1 | 3 | 0 | 1.21 | 0 |
| 20261201-154246-dhcp | dhcp_rogue | hybrid | 1/1 | 3 | 0 | 1.21 | 0 |
| 20261201-154246-dhcp | dhcp_rogue | rule | 1/1 | 3 | 0 | 1.21 | 0 |
| 20261201-154346-port | port_scan | ai | 1/1 | 1 | 0 | 1.17 | 0 |
| 20261201-154346-port | port_scan | hybrid | 1/1 | 1 | 0 | 1.17 | 0 |
| 20261201-154346-port | port_scan | rule | 1/1 | 1 | 0 | 1.17 | 0 |
| 20261201-154414-syn_ | syn_flood | ai | 1/1 | 3 | 0 | 2.25 | 0 |
| 20261201-154414-syn_ | syn_flood | hybrid | 1/1 | 3 | 0 | 2.25 | 0 |
| 20261201-154414-syn_ | syn_flood | rule | 1/1 | 3 | 0 | 2.25 | 0 |
| 20261201-154504-arp_ | arp_spoof | ai | 1/1 | 6 | 0 | 1.06 | 0 |
| 20261201-154504-arp_ | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.06 | 0 |
| 20261201-154504-arp_ | arp_spoof | rule | 1/1 | 6 | 0 | 1.06 | 0 |
| 20261201-154636-mac_ | mac_flood | ai | 1/1 | 7 | 0 | 1.13 | 0 |
| 20261201-154636-mac_ | mac_flood | hybrid | 1/1 | 7 | 0 | 1.13 | 0 |
| 20261201-154636-mac_ | mac_flood | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-154805-dhcp | dhcp_starve | ai | 1/1 | 7 | 4 | 1.18 | 0 |
| 20261201-154805-dhcp | dhcp_starve | hybrid | 1/1 | 7 | 4 | 1.18 | 0 |
| 20261201-154805-dhcp | dhcp_starve | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-154936-port | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-154936-port | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-154936-port | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-155107-syn_ | syn_flood | ai | 1/1 | 7 | 0 | 4.06 | 0 |
| 20261201-155107-syn_ | syn_flood | hybrid | 1/1 | 7 | 0 | 4.06 | 0 |
| 20261201-155107-syn_ | syn_flood | rule | 1/1 | 6 | 0 | 4.06 | 0 |
| 20261201-155236-mixe | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-155236-mixe | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-155236-mixe | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-155407-mixe | arp_spoof | ai | 1/1 | 6 | 0 | 6.48 | 0 |
| 20261201-155407-mixe | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.48 | 0 |
| 20261201-155407-mixe | arp_spoof | rule | 1/1 | 6 | 0 | 1.48 | 0 |
| 20261201-155539-mixe | syn_flood | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-155539-mixe | syn_flood | hybrid | 1/1 | 6 | 0 | 3.43 | 0 |
| 20261201-155539-mixe | syn_flood | rule | 1/1 | 6 | 0 | 3.43 | 0 |
| 20261201-155710-mac_ | mac_flood | ai | 1/1 | 3 | 0 | 1.14 | 0 |
| 20261201-155710-mac_ | mac_flood | hybrid | 1/1 | 3 | 0 | 1.14 | 0 |
| 20261201-155710-mac_ | mac_flood | rule | 1/1 | 2 | 0 | 1.14 | 0 |
| 20261201-155757-dhcp | dhcp_starve | ai | 1/1 | 4 | 1 | 1.32 | 0 |
| 20261201-155757-dhcp | dhcp_starve | hybrid | 1/1 | 4 | 1 | 1.32 | 0 |
| 20261201-155757-dhcp | dhcp_starve | rule | 1/1 | 3 | 0 | 1.32 | 0 |
| 20261201-155857-dhcp | dhcp_rogue | ai | 1/1 | 3 | 0 | 1.18 | 0 |
| 20261201-155857-dhcp | dhcp_rogue | hybrid | 1/1 | 3 | 0 | 1.18 | 0 |
| 20261201-155857-dhcp | dhcp_rogue | rule | 1/1 | 3 | 0 | 1.18 | 0 |
| 20261201-155956-port | port_scan | ai | 1/1 | 1 | 0 | 1.14 | 0 |
| 20261201-155956-port | port_scan | hybrid | 1/1 | 1 | 0 | 1.14 | 0 |
| 20261201-155956-port | port_scan | rule | 1/1 | 1 | 0 | 1.14 | 0 |
| 20261201-160025-syn_ | syn_flood | ai | 1/1 | 3 | 0 | 1.18 | 0 |
| 20261201-160025-syn_ | syn_flood | hybrid | 1/1 | 3 | 0 | 1.18 | 0 |
| 20261201-160025-syn_ | syn_flood | rule | 1/1 | 3 | 0 | 1.18 | 0 |
| 20261201-160113-arp_ | arp_spoof | ai | 1/1 | 6 | 0 | 1.30 | 0 |
| 20261201-160113-arp_ | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.30 | 0 |
| 20261201-160113-arp_ | arp_spoof | rule | 1/1 | 6 | 0 | 1.30 | 0 |
| 20261201-160244-mac_ | mac_flood | ai | 1/1 | 7 | 0 | 1.08 | 0 |
| 20261201-160244-mac_ | mac_flood | hybrid | 1/1 | 7 | 0 | 1.08 | 0 |
| 20261201-160244-mac_ | mac_flood | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-160414-dhcp | dhcp_starve | ai | 1/1 | 7 | 3 | 1.05 | 0 |
| 20261201-160414-dhcp | dhcp_starve | hybrid | 1/1 | 7 | 3 | 1.05 | 0 |
| 20261201-160414-dhcp | dhcp_starve | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-160544-port | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-160544-port | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-160544-port | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-160715-syn_ | syn_flood | ai | 1/1 | 7 | 0 | 4.19 | 0 |
| 20261201-160715-syn_ | syn_flood | hybrid | 1/1 | 7 | 0 | 4.19 | 0 |
| 20261201-160715-syn_ | syn_flood | rule | 1/1 | 6 | 0 | 9.19 | 0 |
| 20261201-160846-mixe | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-160846-mixe | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-160846-mixe | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-161015-mixe | arp_spoof | ai | 1/1 | 6 | 0 | 6.17 | 0 |
| 20261201-161015-mixe | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.17 | 0 |
| 20261201-161015-mixe | arp_spoof | rule | 1/1 | 6 | 0 | 1.17 | 0 |
| 20261201-161147-mixe | syn_flood | ai | 1/1 | 1 | 0 | 13.15 | 0 |
| 20261201-161147-mixe | syn_flood | hybrid | 1/1 | 6 | 0 | 8.15 | 0 |
| 20261201-161147-mixe | syn_flood | rule | 1/1 | 6 | 0 | 8.15 | 0 |
| 20261201-161320-mac_ | mac_flood | ai | 1/1 | 3 | 0 | 1.05 | 0 |
| 20261201-161320-mac_ | mac_flood | hybrid | 1/1 | 3 | 0 | 1.05 | 0 |
| 20261201-161320-mac_ | mac_flood | rule | 1/1 | 2 | 0 | 2.05 | 0 |
| 20261201-161407-dhcp | dhcp_starve | ai | 1/1 | 4 | 1 | 1.36 | 0 |
| 20261201-161407-dhcp | dhcp_starve | hybrid | 1/1 | 4 | 1 | 1.36 | 0 |
| 20261201-161407-dhcp | dhcp_starve | rule | 1/1 | 3 | 0 | 1.36 | 0 |
| 20261201-161507-dhcp | dhcp_rogue | ai | 1/1 | 4 | 0 | 1.13 | 0 |
| 20261201-161507-dhcp | dhcp_rogue | hybrid | 1/1 | 4 | 0 | 1.13 | 0 |
| 20261201-161507-dhcp | dhcp_rogue | rule | 1/1 | 4 | 0 | 1.13 | 0 |
| 20261201-161606-port | port_scan | ai | 1/1 | 1 | 1 | 1.29 | 0 |
| 20261201-161606-port | port_scan | hybrid | 1/1 | 1 | 1 | 0.29 | 0 |
| 20261201-161606-port | port_scan | rule | 1/1 | 1 | 0 | 0.29 | 0 |
| 20261201-161635-syn_ | syn_flood | ai | 1/1 | 3 | 0 | 1.30 | 0 |
| 20261201-161635-syn_ | syn_flood | hybrid | 1/1 | 3 | 0 | 1.30 | 0 |
| 20261201-161635-syn_ | syn_flood | rule | 1/1 | 3 | 0 | 1.30 | 0 |
| 20261201-161722-arp_ | arp_spoof | ai | 1/1 | 6 | 0 | 1.28 | 0 |
| 20261201-161722-arp_ | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.28 | 0 |
| 20261201-161722-arp_ | arp_spoof | rule | 1/1 | 6 | 0 | 1.28 | 0 |
| 20261201-161853-mac_ | mac_flood | ai | 1/1 | 7 | 0 | 1.21 | 0 |
| 20261201-161853-mac_ | mac_flood | hybrid | 1/1 | 7 | 0 | 1.21 | 0 |
| 20261201-161853-mac_ | mac_flood | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-162023-dhcp | dhcp_starve | ai | 1/1 | 7 | 3 | 1.25 | 0 |
| 20261201-162023-dhcp | dhcp_starve | hybrid | 1/1 | 7 | 3 | 1.25 | 0 |
| 20261201-162023-dhcp | dhcp_starve | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-162153-port | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-162153-port | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-162153-port | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-162324-syn_ | syn_flood | ai | 1/1 | 7 | 0 | 2.97 | 0 |
| 20261201-162324-syn_ | syn_flood | hybrid | 1/1 | 7 | 0 | 2.97 | 0 |
| 20261201-162324-syn_ | syn_flood | rule | 1/1 | 6 | 0 | 7.97 | 0 |
| 20261201-162456-mixe | port_scan | ai | 0/1 | 0 | 0 | - | 0 |
| 20261201-162456-mixe | port_scan | hybrid | 0/1 | 0 | 0 | - | 0 |
| 20261201-162456-mixe | port_scan | rule | 0/1 | 0 | 0 | - | 0 |
| 20261201-162629-mixe | arp_spoof | ai | 1/1 | 6 | 0 | 6.11 | 0 |
| 20261201-162629-mixe | arp_spoof | hybrid | 1/1 | 6 | 0 | 1.11 | 0 |
| 20261201-162629-mixe | arp_spoof | rule | 1/1 | 6 | 0 | 1.11 | 0 |
| 20261201-162802-mixe | syn_flood | ai | 1/1 | 1 | 0 | 64.21 | 0 |
| 20261201-162802-mixe | syn_flood | hybrid | 1/1 | 7 | 0 | 4.21 | 0 |
| 20261201-162802-mixe | syn_flood | rule | 1/1 | 6 | 0 | 4.21 | 0 |
| 20261201-162940-arp_ | arp_spoof | ai | 1/1 | 4 | 0 | 0.99 | 0 |
| 20261201-162940-arp_ | arp_spoof | hybrid | 1/1 | 4 | 0 | 0.99 | 0 |
| 20261201-162940-arp_ | arp_spoof | rule | 1/1 | 4 | 0 | 0.99 | 0 |
| 20261201-163039-arp_ | arp_spoof | ai | 1/1 | 4 | 0 | 1.19 | 0 |
| 20261201-163039-arp_ | arp_spoof | hybrid | 1/1 | 4 | 0 | 1.19 | 0 |
| 20261201-163039-arp_ | arp_spoof | rule | 1/1 | 4 | 0 | 1.19 | 0 |
| 20261201-163137-arp_ | arp_spoof | ai | 1/1 | 4 | 0 | 1.33 | 0 |
| 20261201-163137-arp_ | arp_spoof | hybrid | 1/1 | 4 | 0 | 1.33 | 0 |
| 20261201-163137-arp_ | arp_spoof | rule | 1/1 | 4 | 0 | 1.33 | 0 |
| 20261201-163241-norm | (normal) | ai | 0/0 | 0 | 0 | - | 0 |
| 20261201-163241-norm | (normal) | hybrid | 0/0 | 0 | 0 | - | 0 |
| 20261201-163241-norm | (normal) | rule | 0/0 | 0 | 0 | - | 0 |
| 20261201-164338-norm | (normal) | ai | 0/0 | 0 | 0 | - | 0 |
| 20261201-164338-norm | (normal) | hybrid | 0/0 | 0 | 0 | - | 0 |
| 20261201-164338-norm | (normal) | rule | 0/0 | 0 | 0 | - | 0 |
| 20261201-165430-norm | (normal) | ai | 0/0 | 0 | 0 | - | 0 |
| 20261201-165430-norm | (normal) | hybrid | 0/0 | 0 | 0 | - | 0 |
| 20261201-165430-norm | (normal) | rule | 0/0 | 0 | 0 | - | 0 |
| 20261201-170517-norm | (normal) | ai | 0/0 | 0 | 0 | - | 0 |
| 20261201-170517-norm | (normal) | hybrid | 0/0 | 0 | 0 | - | 0 |
| 20261201-170517-norm | (normal) | rule | 0/0 | 0 | 0 | - | 0 |
| 20261201-171549-norm | (normal) | ai | 0/0 | 0 | 0 | - | 0 |
| 20261201-171549-norm | (normal) | hybrid | 0/0 | 0 | 0 | - | 0 |
| 20261201-171549-norm | (normal) | rule | 0/0 | 0 | 0 | - | 0 |
| 20261201-230905-norm | (normal) | ai | 0/0 | 0 | 0 | - | 0 |
| 20261201-230905-norm | (normal) | hybrid | 0/0 | 0 | 0 | - | 0 |
| 20261201-230905-norm | (normal) | rule | 0/0 | 0 | 0 | - | 0 |
