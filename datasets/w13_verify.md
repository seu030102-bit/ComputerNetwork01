# 실험망 데이터 수집·라벨 검증 결과

## 시나리오별 수집 현황

| 시나리오 | 공격 | 실험 수 | 통과 | 경고 | 실패 | 공격 시간(초) |
|---|---|---|---|---|---|---|
| arp_spoof | arp_spoof | 10 | 10 | 0 | 0 | 310 |
| arp_spoof_slow | arp_spoof | 10 | 0 | 10 | 0 | 630 |
| dhcp_rogue | dhcp_rogue | 10 | 9 | 1 | 0 | 320 |
| dhcp_starve | dhcp_starve | 10 | 10 | 0 | 0 | 308 |
| dhcp_starve_slow | dhcp_starve | 10 | 10 | 0 | 0 | 613 |
| mac_flood | mac_flood | 10 | 10 | 0 | 0 | 207 |
| mac_flood_slow | mac_flood | 10 | 10 | 0 | 0 | 609 |
| mixed_arp_spoof | arp_spoof | 10 | 0 | 10 | 0 | 632 |
| mixed_attack | port_scan | 10 | 10 | 0 | 0 | 614 |
| mixed_syn_flood | syn_flood | 10 | 10 | 0 | 0 | 618 |
| normal | normal | 6 | 6 | 0 | 0 | 0 |
| port_scan | port_scan | 10 | 10 | 0 | 0 | 6 |
| port_scan_slow | port_scan | 10 | 0 | 10 | 0 | 619 |
| syn_flood | syn_flood | 10 | 10 | 0 | 0 | 208 |
| syn_flood_slow | syn_flood | 10 | 10 | 0 | 0 | 609 |

## 11주차 체크리스트

- ✅ 공격별 반복 수집 (공격마다 실패 없는 실험 10회 이상): arp_spoof 30, mac_flood 20, dhcp_rogue 10, dhcp_starve 20, port_scan 30, syn_flood 30
- ✅ 라벨 검증: 실험 146개 중 실패 0개
- ✅ 정상 60분 이상: 정상 전용 실험 60.3분 (공격 실험의 워밍업·쿨다운 정상 구간 50.6분 별도)

## 실패·경고 상세

- **20261201-133511-arp_spoof_slow** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 6.1초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-133944-port_scan_slow** (경고)
  - 경고: [a01 port_scan] 흔적이 start_ts 보다 31.1초 늦게 시작
  - 경고: [a01 port_scan] 흔적이 end_ts 보다 15.2초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-134418-mixed_arp_spoof** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.3초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-135222-arp_spoof_slow** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 6.3초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-135653-port_scan_slow** (경고)
  - 경고: [a01 port_scan] 흔적이 start_ts 보다 30.4초 늦게 시작
  - 경고: [a01 port_scan] 흔적이 end_ts 보다 14.5초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-140124-mixed_arp_spoof** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.6초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-140924-arp_spoof_slow** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.7초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-141357-port_scan_slow** (경고)
  - 경고: [a01 port_scan] 흔적이 start_ts 보다 31.0초 늦게 시작
  - 경고: [a01 port_scan] 흔적이 end_ts 보다 15.0초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-141828-mixed_arp_spoof** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 5.0초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-142632-arp_spoof_slow** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.6초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-143102-port_scan_slow** (경고)
  - 경고: [a01 port_scan] 흔적이 start_ts 보다 31.0초 늦게 시작
  - 경고: [a01 port_scan] 흔적이 end_ts 보다 15.0초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-143538-mixed_arp_spoof** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.3초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-144342-arp_spoof_slow** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 5.9초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-144814-port_scan_slow** (경고)
  - 경고: [a01 port_scan] 흔적이 start_ts 보다 31.0초 늦게 시작
  - 경고: [a01 port_scan] 흔적이 end_ts 보다 15.4초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-145246-mixed_arp_spoof** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.4초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-145837-dhcp_rogue** (경고)
  - 경고: [a01 dhcp_rogue] 흔적이 end_ts 보다 3.1초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-150052-arp_spoof_slow** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.3초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-150523-port_scan_slow** (경고)
  - 경고: [a01 port_scan] 흔적이 start_ts 보다 31.1초 늦게 시작
  - 경고: [a01 port_scan] 흔적이 end_ts 보다 14.2초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-150953-mixed_arp_spoof** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.6초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-152854-arp_spoof_slow** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 5.1초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-153325-port_scan_slow** (경고)
  - 경고: [a01 port_scan] 흔적이 start_ts 보다 31.1초 늦게 시작
  - 경고: [a01 port_scan] 흔적이 end_ts 보다 14.6초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-153757-mixed_arp_spoof** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.8초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-154504-arp_spoof_slow** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.7초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-154936-port_scan_slow** (경고)
  - 경고: [a01 port_scan] 흔적이 start_ts 보다 29.5초 늦게 시작
  - 경고: [a01 port_scan] 흔적이 end_ts 보다 14.4초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-155407-mixed_arp_spoof** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 5.4초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-160113-arp_spoof_slow** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.7초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-160544-port_scan_slow** (경고)
  - 경고: [a01 port_scan] 흔적이 start_ts 보다 30.3초 늦게 시작
  - 경고: [a01 port_scan] 흔적이 end_ts 보다 15.9초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-161015-mixed_arp_spoof** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 5.0초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-161722-arp_spoof_slow** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 6.0초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-162153-port_scan_slow** (경고)
  - 경고: [a01 port_scan] 흔적이 start_ts 보다 31.1초 늦게 시작
  - 경고: [a01 port_scan] 흔적이 end_ts 보다 15.1초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
- **20261201-162629-mixed_arp_spoof** (경고)
  - 경고: [a01 arp_spoof] 흔적이 end_ts 보다 4.3초 일찍 끝남 (공격이 일찍 끝났으면 정상, 예: nmap 스캔 완료)
