# DNS·HTTP 공격과 스위치 3대 실험 (2026-12-26~27)

팀 PC(WSL2)에서 `env/rehearsal.py --set multi`와 `--set web`을 번갈아 5번씩 돌렸다. 규칙 탐지와 OS-Ken 차단을 켰고, `multi_dhcp_join_6`만
AI도 함께 켰다. 50회 모두 통과했고 종류가 틀린 경보와 공격자가 아닌 대상의 차단은 없었다. 5/5의 95% 신뢰구간 하한은 약 57%다.

| 장면 | 내용 | 성공 | 탐지 중앙값 (범위, 초) | 차단 중앙값 (범위, 초) |
|---|---|---:|---:|---:|
| dns_spoof | 위조 DNS 응답 초당 10개 | 5/5 | 1.56 (1.41–1.74) | 1.69 (1.51–1.87) |
| dns_spoof_slow | 위조 DNS 응답 5초에 1개 | 5/5 | 1.47 (0.93–1.77) | 1.64 (0.99–1.86) |
| http_flood | HTTP 요청 초당 50개 | 5/5 | 1.41 (1.25–1.59) | 1.44 (1.42–1.65) |
| http_flood_slow | HTTP 요청 초당 4개 | 5/5 | 8.14 (4.45–9.73) | 8.27 (4.48–9.89) |
| multi_arp_spoof | 다른 스위치의 피해자를 노린 ARP 스푸핑 | 5/5 | 1.54 (1.28–2.47) | 1.70 (1.30–2.63) |
| multi_two_arp | 공격자 2명(s2, s3)이 동시에 ARP 스푸핑 | 5/5 | 1.51 (1.03–1.95) | 1.59 (1.09–2.08) |
| multi_two_flood | 공격자 2명이 동시에 MAC 플러딩 | 5/5 | 1.78 (1.36–2.29) | 1.91 (1.50–2.45) |
| multi_syn_dhcp | SYN 플러드와 DHCP 고갈을 동시에 | 5/5 | 4.52 (2.56–4.68) | 4.71 (2.73–4.74) |
| multi_dns_http | DNS 스푸핑과 HTTP 플러드를 동시에 | 5/5 | 1.36 (0.86–1.62) | 1.44 (0.92–1.74) |
| multi_dhcp_join_6 | 정상 기기 6대 동시 접속 | 5/5 (막지 않음) | — | — |

- 공격자가 2명인 장면은 **둘 다** 종류에 맞게 탐지하고 차단해야 통과다. 시간은 둘 중 늦은 쪽이다.
- `multi_*`는 공격이 끝난 뒤 차단이 남은 상태에서 정상 호스트 5쌍(같은 스위치 안, 스위치 사이)이 ping으로 통신되는지 확인한다. 30회 모두 5/5였다.
- 새 규칙 R8(DNS)·R9(HTTP)은 12월 23일 정상 트래픽 10.7분(패킷 54,768개)에 다시 돌려 경보 0건이었다. 정상 최댓값은 HTTP 요청 1초 4개,
  5초 6개이고 임계치는 20개, 15개다.
- 측정 전 시험 실행에서 HTTP 공격을 막은 뒤 SYN 재시도가 `syn_flood`로 한 번 더 경보되는 문제를 찾아 고쳤다. 그 실행은 이 표에 넣지 않았다.
- DNS 스푸핑은 위조 응답을 보내기만 한다. 피해자가 가짜 주소를 실제로 쓰게 되는지는 확인하지 않았다.
- AI 모델은 DNS·HTTP 공격을 학습하지 않았다. 이 표의 탐지는 모두 규칙이다.

## 원본

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| multi_arp_spoof | block | 통과 | 1 | 1.28 | 1.30 | 정상 통신 5/5 | data/runs/20261226-232716-multi_arp_spoof |
| multi_two_arp | block | 통과 | 2 | 1.27 | 1.47 | 정상 통신 5/5 | data/runs/20261226-232825-multi_two_arp |
| multi_two_flood | block | 통과 | 3 | 2.29 | 2.45 | 정상 통신 5/5 | data/runs/20261226-232934-multi_two_flood |
| multi_syn_dhcp | block | 통과 | 4 | 4.58 | 4.73 | 정상 통신 5/5 | data/runs/20261226-233033-multi_syn_dhcp |
| multi_dns_http | block | 통과 | 2 | 1.62 | 1.74 | 정상 통신 5/5 | data/runs/20261226-233140-multi_dns_http |
| multi_dhcp_join_6 | quiet | 통과 | 2 | - | - | 경보 2건(차단 없음), 정상 통신 5/5 | data/runs/20261226-233250-multi_dhcp_join_6 |
| dns_spoof | block | 통과 | 1 | 1.41 | 1.55 | - | data/runs/20261226-233357-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 1.53 | 1.73 | - | data/runs/20261226-233456-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 1.36 | 1.44 | - | data/runs/20261226-233627-http_flood |
| http_flood_slow | block | 통과 | 1 | 8.27 | 8.27 | - | data/runs/20261226-233715-http_flood_slow |
| multi_arp_spoof | block | 통과 | 1 | 1.81 | 1.92 | 정상 통신 5/5 | data/runs/20261226-233844-multi_arp_spoof |
| multi_two_arp | block | 통과 | 2 | 1.59 | 1.65 | 정상 통신 5/5 | data/runs/20261226-233952-multi_two_arp |
| multi_two_flood | block | 통과 | 3 | 1.36 | 1.50 | 정상 통신 5/5 | data/runs/20261226-234100-multi_two_flood |
| multi_syn_dhcp | block | 통과 | 5 | 2.56 | 2.73 | 정상 통신 5/5 | data/runs/20261226-234157-multi_syn_dhcp |
| multi_dns_http | block | 통과 | 2 | 1.03 | 1.19 | 정상 통신 5/5 | data/runs/20261226-234305-multi_dns_http |
| multi_dhcp_join_6 | quiet | 통과 | 2 | - | - | 경보 2건(차단 없음), 정상 통신 5/5 | data/runs/20261226-234415-multi_dhcp_join_6 |
| dns_spoof | block | 통과 | 1 | 1.73 | 1.87 | - | data/runs/20261226-234522-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 1.77 | 1.86 | - | data/runs/20261226-234621-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 1.41 | 1.44 | - | data/runs/20261226-234754-http_flood |
| http_flood_slow | block | 통과 | 1 | 8.14 | 8.29 | - | data/runs/20261226-234841-http_flood_slow |
| multi_arp_spoof | block | 통과 | 1 | 1.42 | 1.49 | 정상 통신 5/5 | data/runs/20261226-235012-multi_arp_spoof |
| multi_two_arp | block | 통과 | 2 | 1.03 | 1.09 | 정상 통신 5/5 | data/runs/20261226-235118-multi_two_arp |
| multi_two_flood | block | 통과 | 3 | 2.08 | 2.12 | 정상 통신 5/5 | data/runs/20261226-235226-multi_two_flood |
| multi_syn_dhcp | block | 통과 | 4 | 4.52 | 4.71 | 정상 통신 5/5 | data/runs/20261226-235326-multi_syn_dhcp |
| multi_dns_http | block | 통과 | 2 | 1.37 | 1.53 | 정상 통신 5/5 | data/runs/20261226-235433-multi_dns_http |
| multi_dhcp_join_6 | quiet | 통과 | 2 | - | - | 경보 2건(차단 없음), 정상 통신 5/5 | data/runs/20261226-235542-multi_dhcp_join_6 |
| dns_spoof | block | 통과 | 1 | 1.41 | 1.51 | - | data/runs/20261226-235649-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 1.42 | 1.47 | - | data/runs/20261226-235748-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 1.25 | 1.42 | - | data/runs/20261226-235919-http_flood |
| http_flood_slow | block | 통과 | 1 | 4.45 | 4.64 | - | data/runs/20261227-000009-http_flood_slow |
| multi_arp_spoof | block | 통과 | 1 | 1.54 | 1.70 | 정상 통신 5/5 | data/runs/20261227-000136-multi_arp_spoof |
| multi_two_arp | block | 통과 | 2 | 1.95 | 2.08 | 정상 통신 5/5 | data/runs/20261227-000244-multi_two_arp |
| multi_two_flood | block | 통과 | 3 | 1.78 | 1.91 | 정상 통신 5/5 | data/runs/20261227-000347-multi_two_flood |
| multi_syn_dhcp | block | 통과 | 4 | 4.68 | 4.74 | 정상 통신 5/5 | data/runs/20261227-000447-multi_syn_dhcp |
| multi_dns_http | block | 통과 | 2 | 1.36 | 1.44 | 정상 통신 5/5 | data/runs/20261227-000555-multi_dns_http |
| multi_dhcp_join_6 | quiet | 통과 | 1 | - | - | 경보 1건(차단 없음), 정상 통신 5/5 | data/runs/20261227-000704-multi_dhcp_join_6 |
| dns_spoof | block | 통과 | 1 | 1.74 | 1.78 | - | data/runs/20261227-000810-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 0.93 | 0.99 | - | data/runs/20261227-000910-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 1.59 | 1.65 | - | data/runs/20261227-001043-http_flood |
| http_flood_slow | block | 통과 | 1 | 4.46 | 4.48 | - | data/runs/20261227-001132-http_flood_slow |
| multi_arp_spoof | block | 통과 | 1 | 2.47 | 2.63 | 정상 통신 5/5 | data/runs/20261227-001301-multi_arp_spoof |
| multi_two_arp | block | 통과 | 2 | 1.51 | 1.59 | 정상 통신 5/5 | data/runs/20261227-001409-multi_two_arp |
| multi_two_flood | block | 통과 | 3 | 1.51 | 1.68 | 정상 통신 5/5 | data/runs/20261227-001512-multi_two_flood |
| multi_syn_dhcp | block | 통과 | 4 | 2.74 | 2.90 | 정상 통신 5/5 | data/runs/20261227-001611-multi_syn_dhcp |
| multi_dns_http | block | 통과 | 2 | 0.86 | 0.92 | 정상 통신 5/5 | data/runs/20261227-001720-multi_dns_http |
| multi_dhcp_join_6 | quiet | 통과 | 2 | - | - | 경보 2건(차단 없음), 정상 통신 5/5 | data/runs/20261227-001830-multi_dhcp_join_6 |
| dns_spoof | block | 통과 | 1 | 1.56 | 1.69 | - | data/runs/20261227-001937-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 1.47 | 1.64 | - | data/runs/20261227-002037-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 1.46 | 1.47 | - | data/runs/20261227-002209-http_flood |
| http_flood_slow | block | 통과 | 1 | 9.73 | 9.89 | - | data/runs/20261227-002258-http_flood_slow |
