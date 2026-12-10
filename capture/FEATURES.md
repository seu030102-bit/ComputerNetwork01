# 특징 정리 (P2, 13주차)

탐지기(P4 규칙, P3 AI)가 받는 특징을 한곳에 정리합니다. 형식의 공식 정의는
[`docs/data-format.md`](../docs/data-format.md) 2.2·2.3, 계산 코드는 [`features.py`](features.py) 하나입니다
(오프라인 `extract.py`와 실시간 `live.py`가 같은 코드).

## 1. 특징 사전

### feat_host — 창 하나 × 출발지 MAC 하나

| 특징 | 뜻 | 잡는 공격 | 계산 메모 |
|---|---|---|---|
| `pkts`, `bytes` | 보낸 패킷·바이트 수 | port_scan, (양) | 미러 캡처 기준. 바이트는 이더넷 헤더 포함 |
| `arp_req` | 보낸 ARP 요청 | – | `recent_req`에 대상 IP·시각 기록 |
| `arp_rep` | 보낸 ARP 응답(gratuitous 포함) | arp_spoof (5초 창) | |
| `arp_grat` | 보낸 gratuitous ARP (psrc = pdst) | arp_spoof 변형 | **지금 데이터에선 항상 0** (공격 도구가 일반 응답을 씀) |
| `arp_rep_unsolicited` | 최근 5초 안에 그 IP를 묻는 요청이 없었는데 보낸 응답 | arp_spoof | 정상 최댓값 0 |
| `arp_ip_claims` | ARP로 "내 IP"라고 주장한 서로 다른 IP 수 | – | |
| `arp_ip_conflicts` | 주장한 IP 중 대응표에 **다른 MAC**으로 있는 IP 수 | arp_spoof | 대응표 규칙은 아래 2절 |
| `dhcp_offer`, `dhcp_ack` | 보낸 DHCP OFFER, ACK | dhcp_rogue | **정상 서버도 dhcp_starve 중엔 OFFER를 초당 수백 개** 보냄 → 정상 서버 목록과 같이 봐야 함 |
| `dhcp_discover` | 보낸 DISCOVER | dhcp_starve | 가짜 MAC으로 보내므로 호스트별로는 1개씩 흩어짐 → feat_seg 쪽이 주력 |
| `tcp_syn` | 보낸 SYN(ACK 없음) | syn_flood, port_scan | |
| `tcp_synack_in`, `tcp_rst_in`, `icmp_unreach_in` | 받은 SYN+ACK / RST / ICMP 도달 불가 | port_scan(닫힌 포트 → RST) | 목적지 MAC 기준 |
| `dst_ips`, `dst_ports` | 서로 다른 목적지 IP / TCP·UDP 포트 수 | port_scan | |
| `top_dst_share` | 가장 많이 보낸 목적지 IP 비율 | syn_flood(한 곳 집중) | |
| `dns_resp` | 보낸 DNS 응답 | dns_spoof(예정) | |

### feat_seg — 창 하나 × 스위치 포트 하나

| 특징 | 뜻 | 잡는 공격 |
|---|---|---|
| `pkts`, `bytes` | 이 포트로 들어온 패킷·바이트 | – |
| `src_macs`, `new_src_macs` | 서로 다른 출발지 MAC / 이번 실험에서 처음 본 MAC | mac_flood, dhcp_starve |
| `dhcp_discover`, `dhcp_chaddrs` | DISCOVER 수 / DISCOVER 안의 서로 다른 클라이언트 MAC(chaddr) 수 | dhcp_starve |
| `dhcp_offer`, `dhcp_servers` | OFFER 수 / OFFER를 보낸 서로 다른 MAC 수 | dhcp_rogue |
| `arp_rep`, `tcp_syn` | ARP 응답 / SYN 수 | 보조 |

오프라인 pcap은 들어온 포트를 모르므로 meta의 MAC→포트로 역산하고, 모르는 MAC(가짜 MAC)은 포트 `null` 구간에 모입니다.

## 2. IP-MAC 대응표 규칙 (P4 사전 차단과 공유)

| 상황 | 처리 |
|---|---|
| ARP 응답, 표에 IP 없음 | (IP, 보낸 MAC) 등록 |
| ARP 응답, 표의 MAC과 다름 | **충돌** (`arp_ip_conflicts`, P4 `pre_drop`) |
| DHCP ACK | `yiaddr` → **클라이언트 MAC(`chaddr`)** 로 덮어씀. 정상 DHCP 서버(meta `dhcp_servers`)가 보낸 ACK만 믿음 |

13주차 수정: 예전 코드는 ACK의 `yiaddr`를 **ACK를 보낸 서버 MAC**에 묶었습니다(버그).
지금까지 수집한 실험에는 DHCP ACK가 한 번도 없어서(호스트가 고정 IP) 기존 특징 값은 바뀌지 않았고,
21개 실험을 다시 추출해 바이트 단위로 같음을 확인했습니다. P4 `sdn/binding.py`와 같은 규칙이 됐습니다.

> **P4 참고:** 우리 실험망에선 DHCP ACK가 안 나오므로 사전 차단 대응표는 사실상 "처음 본 ARP" 학습으로 채워집니다.
> ACK로 학습하는 경로를 시험하려면 클라이언트가 `dhclient`로 주소를 받는 시나리오가 필요합니다.

## 3. 특징별 분리도 (w11_lab 데이터)

`python3 capture/feature_stats.py`가 `data/dataset/*.csv`로 아래 절을 다시 만듭니다.
숫자 = 그 공격 창 중 값이 **정상 창 p99보다 큰 비율** (1.00이면 임계치 하나로 완전히 나뉨, `·`는 0).
경계 창(`ambiguous=1`)은 뺐습니다.

읽는 법·결론:

- 공격마다 1.00에 가까운 특징이 최소 하나 있음 → 규칙 R1~R7이 고른 특징과 일치.
- **mac_flood는 feat_host로는 안 잡힘**(가짜 MAC이 1~2패킷씩 흩어짐) → feat_seg `new_src_macs`가 유일한 신호. AI(feat_host만 사용)는 mac_flood에 약할 수밖에 없음.
- **dhcp_offer의 정상 최댓값이 540**: dhcp_starve 중 정상 서버의 응답. 규칙 R4처럼 "정상 서버가 아닌 MAC" 조건이 꼭 필요. AI 학습 때 주의.
- `arp_grat`, `dhcp_ack`는 지금 데이터에서 항상 0 → 학습에 도움 안 됨(빼도 됨). 형식은 유지(회피 공격·DHCP 시나리오용).
- `tcp_syn`·`tcp_rst_in`·`dst_ports`의 높은 상관은 port_scan 3행이 만든 것이라 중복이라 보기 어려움. `src_macs`~`new_src_macs`, `dhcp_discover`~`dhcp_chaddrs`는 실제로 거의 같은 값.
- feat_seg 5초 창의 dhcp_starve·mac_flood 분리도(0.75~0.78)가 1초 창(0.94)보다 낮은 건, 5초 창이 공격 시작·끝 경계에 많이 걸리기 때문. **mac_flood·dhcp_starve는 1초 창**으로 보는 게 맞음(현재 규칙과 같음).

<!-- feature_stats:begin -->
### feat_host (호스트별) · 1초 창

정상 창 8,905개, 공격 창 arp_spoof 88, dhcp_rogue 33, dhcp_starve 846, mac_flood 1073, port_scan 3, syn_flood 60

| 특징 | 정상 평균 | 정상 p99 | 정상 최대 | arp_spoof | dhcp_rogue | dhcp_starve | mac_flood | port_scan | syn_flood | 쓰는 곳 |
|---|---|---|---|---|---|---|---|---|---|---|
| `pkts` | 25.33 | 95 | 2022 | · | · | · | · | **1.00** | · | AI |
| `bytes` | 47837.92 | 546681 | 789160 | · | · | · | · | · | · | AI |
| `arp_req` | 0.09 | 3 | 6 | · | · | · | · | 0.33 | · | AI |
| `arp_rep` | 0.06 | 2 | 6 | 0.02 | · | · | · | · | · | AI |
| `arp_grat` | 0.00 | 0 | 0 | · | · | · | · | · | · | AI |
| `arp_rep_unsolicited` | 0.00 | 0 | 0 | **1.00** | · | · | · | · | · | 규칙, AI |
| `arp_ip_claims` | 0.04 | 1 | 1 | · | · | · | · | · | · | AI |
| `arp_ip_conflicts` | 0.00 | 0 | 0 | **1.00** | · | · | · | · | · | 규칙, AI |
| `dhcp_offer` | 0.28 | 0 | 540 | · | **0.91** | · | · | · | · | 규칙, AI |
| `dhcp_ack` | 0.00 | 0 | 0 | · | · | · | · | · | · | 규칙, AI |
| `dhcp_discover` | 0.00 | 0 | 0 | · | · | **0.99** | · | · | · | 규칙, AI |
| `tcp_syn` | 0.79 | 4 | 6 | · | · | · | · | **1.00** | **0.98** | 규칙, AI |
| `tcp_synack_in` | 0.77 | 4 | 6 | · | · | · | · | · | · | AI |
| `tcp_rst_in` | 0.85 | 10 | 38 | · | · | · | · | **1.00** | · | 규칙, AI |
| `icmp_unreach_in` | 0.00 | 0 | 3 | · | · | · | · | · | · | AI |
| `dst_ips` | 1.44 | 3 | 20 | · | · | · | · | · | · | 규칙, AI |
| `dst_ports` | 1.48 | 7 | 20 | · | · | · | · | **1.00** | · | 규칙, AI |
| `dns_resp` | 0.38 | 8 | 12 | · | · | · | · | · | · | AI |
| `top_dst_share` | 0.88 | 1 | 1 | · | · | · | · | · | · | AI |

- 공격별 가장 잘 가르는 특징: arp_spoof → `arp_rep_unsolicited` (1.00), dhcp_rogue → `dhcp_offer` (0.91), dhcp_starve → `dhcp_discover` (0.99), port_scan → `pkts` (1.00), syn_flood → `tcp_syn` (0.98)
- 실험 데이터에서 항상 0: `arp_grat`, `dhcp_ack`
- 거의 같은 값(상관 ≥ 0.98): `tcp_syn`~`tcp_rst_in` (0.994), `tcp_syn`~`dst_ports` (0.992), `tcp_rst_in`~`dst_ports` (0.992)

### feat_host (호스트별) · 5초 창

정상 창 2,178개, 공격 창 arp_spoof 18, dhcp_rogue 21, dhcp_starve 803, mac_flood 1005, port_scan 3, syn_flood 12

| 특징 | 정상 평균 | 정상 p99 | 정상 최대 | arp_spoof | dhcp_rogue | dhcp_starve | mac_flood | port_scan | syn_flood | 쓰는 곳 |
|---|---|---|---|---|---|---|---|---|---|---|
| `pkts` | 103.57 | 331 | 2153 | · | · | · | · | **1.00** | · | AI |
| `bytes` | 195590.39 | 1.08385e+06 | 1.45475e+06 | · | · | · | · | · | · | AI |
| `arp_req` | 0.38 | 6 | 15 | · | · | · | · | · | · | AI |
| `arp_rep` | 0.26 | 3 | 6 | **1.00** | · | · | · | · | · | AI |
| `arp_grat` | 0.00 | 0 | 0 | · | · | · | · | · | · | AI |
| `arp_rep_unsolicited` | 0.00 | 0 | 0 | **1.00** | · | · | · | · | · | 규칙, AI |
| `arp_ip_claims` | 0.15 | 1 | 1 | · | · | · | · | · | · | AI |
| `arp_ip_conflicts` | 0.00 | 0 | 0 | **1.00** | · | · | · | · | · | 규칙, AI |
| `dhcp_offer` | 1.16 | 0 | 660 | · | **1.00** | · | · | · | · | 규칙, AI |
| `dhcp_ack` | 0.00 | 0 | 0 | · | · | · | · | · | · | 규칙, AI |
| `dhcp_discover` | 0.00 | 0 | 0 | · | · | **0.99** | · | · | · | 규칙, AI |
| `tcp_syn` | 3.22 | 10 | 16 | · | · | · | · | **1.00** | **1.00** | 규칙, AI |
| `tcp_synack_in` | 3.16 | 10 | 16 | · | · | · | · | · | · | AI |
| `tcp_rst_in` | 3.48 | 20 | 174 | · | · | · | · | **1.00** | · | 규칙, AI |
| `icmp_unreach_in` | 0.00 | 0 | 3 | · | · | · | · | · | · | AI |
| `dst_ips` | 2.26 | 3 | 88 | · | · | · | · | · | · | 규칙, AI |
| `dst_ports` | 4.44 | 20 | 87 | · | · | · | · | **1.00** | · | 규칙, AI |
| `dns_resp` | 1.54 | 16 | 24 | · | · | · | · | · | · | AI |
| `top_dst_share` | 0.80 | 1 | 1 | · | · | · | · | · | · | AI |

- 공격별 가장 잘 가르는 특징: arp_spoof → `arp_rep` (1.00), dhcp_rogue → `dhcp_offer` (1.00), dhcp_starve → `dhcp_discover` (0.99), port_scan → `pkts` (1.00), syn_flood → `tcp_syn` (1.00)
- 실험 데이터에서 항상 0: `arp_grat`, `dhcp_ack`
- 거의 같은 값(상관 ≥ 0.98): `arp_rep_unsolicited`~`arp_ip_conflicts` (0.984)

### feat_seg (포트 구간별) · 1초 창

정상 창 8,905개, 공격 창 arp_spoof 88, dhcp_rogue 33, dhcp_starve 95, mac_flood 62, port_scan 3, syn_flood 60

| 특징 | 정상 평균 | 정상 p99 | 정상 최대 | arp_spoof | dhcp_rogue | dhcp_starve | mac_flood | port_scan | syn_flood | 쓰는 곳 |
|---|---|---|---|---|---|---|---|---|---|---|
| `pkts` | 25.33 | 95 | 2022 | · | · | · | · | **1.00** | · | - |
| `bytes` | 47837.92 | 546681 | 789160 | · | · | · | · | · | · | - |
| `src_macs` | 1.00 | 1 | 1 | · | · | **0.94** | **0.94** | · | · | 규칙 |
| `new_src_macs` | 0.01 | 1 | 1 | · | · | **0.94** | **0.94** | · | · | 규칙 |
| `dhcp_discover` | 0.00 | 0 | 0 | · | · | **0.94** | · | · | · | 규칙 |
| `dhcp_chaddrs` | 0.00 | 0 | 0 | · | · | **0.94** | · | · | · | 규칙 |
| `dhcp_offer` | 0.28 | 0 | 540 | · | **0.91** | · | · | · | · | 규칙 |
| `dhcp_servers` | 0.01 | 0 | 1 | · | **0.91** | · | · | · | · | 규칙 |
| `arp_rep` | 0.06 | 2 | 6 | 0.02 | · | · | · | · | · | - |
| `tcp_syn` | 0.79 | 4 | 6 | · | · | · | · | **1.00** | **0.98** | 규칙 |

- 공격별 가장 잘 가르는 특징: arp_spoof → `arp_rep` (0.02), dhcp_rogue → `dhcp_offer` (0.91), dhcp_starve → `src_macs` (0.94), mac_flood → `src_macs` (0.94), port_scan → `pkts` (1.00), syn_flood → `tcp_syn` (0.98)
- 실험 데이터에서 항상 0: 없음
- 거의 같은 값(상관 ≥ 0.98): `src_macs`~`new_src_macs` (0.997), `dhcp_discover`~`dhcp_chaddrs` (1.000)

### feat_seg (포트 구간별) · 5초 창

정상 창 2,178개, 공격 창 arp_spoof 18, dhcp_rogue 21, dhcp_starve 23, mac_flood 16, port_scan 3, syn_flood 12

| 특징 | 정상 평균 | 정상 p99 | 정상 최대 | arp_spoof | dhcp_rogue | dhcp_starve | mac_flood | port_scan | syn_flood | 쓰는 곳 |
|---|---|---|---|---|---|---|---|---|---|---|
| `pkts` | 103.57 | 331 | 2153 | · | · | · | · | **1.00** | · | - |
| `bytes` | 195590.39 | 1.08385e+06 | 1.45475e+06 | · | · | · | · | · | · | - |
| `src_macs` | 1.00 | 1 | 1 | · | · | 0.78 | 0.75 | · | · | 규칙 |
| `new_src_macs` | 0.06 | 1 | 1 | · | · | 0.78 | 0.75 | · | · | 규칙 |
| `dhcp_discover` | 0.00 | 0 | 0 | · | · | 0.78 | · | · | · | 규칙 |
| `dhcp_chaddrs` | 0.00 | 0 | 0 | · | · | 0.78 | · | · | · | 규칙 |
| `dhcp_offer` | 1.16 | 0 | 660 | · | **1.00** | · | · | · | · | 규칙 |
| `dhcp_servers` | 0.01 | 0 | 1 | · | **1.00** | · | · | · | · | 규칙 |
| `arp_rep` | 0.26 | 3 | 6 | **1.00** | · | · | · | · | · | - |
| `tcp_syn` | 3.22 | 10 | 16 | · | · | · | · | **1.00** | **1.00** | 규칙 |

- 공격별 가장 잘 가르는 특징: arp_spoof → `arp_rep` (1.00), dhcp_rogue → `dhcp_offer` (1.00), dhcp_starve → `src_macs` (0.78), mac_flood → `src_macs` (0.75), port_scan → `pkts` (1.00), syn_flood → `tcp_syn` (1.00)
- 실험 데이터에서 항상 0: 없음
- 거의 같은 값(상관 ≥ 0.98): `src_macs`~`new_src_macs` (1.000), `dhcp_discover`~`dhcp_chaddrs` (1.000)

<!-- feature_stats:end -->
