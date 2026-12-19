# w15 대응 시간표

탐지 시간 = 공격 시작(`label.start_ts`) → 첫 맞은 경보 `ts`.
차단 시간 = 공격 시작 → 첫 `block`/`pre_drop` action `ts`.
차단 지연 = 차단 시간 − 탐지 시간.
값: 중앙값 (최소–최대). n = 탐지된 실험 수.

## 탐지 시간 (w13 반복 실험 10회, 맞은 경보 기준)

| 시나리오 | 탐지기 | n | 탐지 시간(s) [중앙값 (최소–최대)] |
|---|---|---|---|
| arp_spoof | rule | 10 | 1.19 (0.99–1.38) |
| arp_spoof | ai | 10 | 1.19 (0.99–1.38) |
| arp_spoof | hybrid | 10 | 1.19 (0.99–1.38) |
| arp_spoof_slow | rule | 10 | 1.25 (1.00–1.61) |
| arp_spoof_slow | ai | 10 | 1.25 (1.00–1.61) |
| arp_spoof_slow | hybrid | 10 | 1.25 (1.00–1.61) |
| dhcp_rogue | rule | 10 | 1.12 (0.67–1.21) |
| dhcp_rogue | ai | 10 | 1.12 (0.67–1.21) |
| dhcp_rogue | hybrid | 10 | 1.12 (0.67–1.21) |
| dhcp_starve | rule | 10 | 1.23 (1.04–1.95) |
| dhcp_starve | ai | 10 | 1.21 (0.95–1.49) |
| dhcp_starve | hybrid | 10 | 1.21 (0.95–1.49) |
| dhcp_starve_slow | ai | 10 | 1.22 (1.05–1.43) |
| dhcp_starve_slow | hybrid | 10 | 1.22 (1.05–1.43) |
| mac_flood | rule | 10 | 1.25 (1.14–3.32) |
| mac_flood | ai | 10 | 1.19 (0.95–1.32) |
| mac_flood | hybrid | 10 | 1.19 (0.95–1.32) |
| mac_flood_slow | ai | 10 | 1.17 (1.03–2.35) |
| mac_flood_slow | hybrid | 10 | 1.17 (1.03–2.35) |
| mixed_arp_spoof | rule | 10 | 1.10 (1.05–1.48) |
| mixed_arp_spoof | ai | 10 | 6.10 (6.05–7.13) |
| mixed_arp_spoof | hybrid | 10 | 1.10 (1.05–1.48) |
| mixed_syn_flood | rule | 10 | 4.15 (3.43–8.15) |
| mixed_syn_flood | ai | 5 | 14.09 (12.94–64.21) |
| mixed_syn_flood | hybrid | 10 | 4.15 (3.43–8.15) |
| port_scan | rule | 10 | 0.41 (0.20–1.17) |
| port_scan | ai | 10 | 1.19 (0.48–3.34) |
| port_scan | hybrid | 10 | 0.41 (0.20–1.17) |
| syn_flood | rule | 10 | 1.35 (1.12–2.25) |
| syn_flood | ai | 10 | 1.19 (1.06–2.25) |
| syn_flood | hybrid | 10 | 1.19 (1.06–2.25) |
| syn_flood_slow | rule | 10 | 7.98 (3.58–9.19) |
| syn_flood_slow | ai | 10 | 3.43 (2.97–4.63) |
| syn_flood_slow | hybrid | 10 | 3.43 (2.97–4.63) |

## 차단 시간 (w14 실시간 실험, 공격별 5회, 규칙 탐지기)

출처: `eval/results/w14/response_time.md` — `run_demo.sh --live --controller=remote`, 규칙 탐지기, OS-Ken(PR #19 코드).

| 공격 | 실험 | 탐지 | 대응 시간(s) 평균 [최소–최대] | 탐지→차단(s) 평균 | 비고 |
|---|---|---|---|---|---|
| arp_spoof | 5 | 5/5 | 1.65 [1.53–1.82] | 0.10 | |
| dhcp_rogue | 5 | 5/5 | 1.69 [1.55–1.83] | 0.11 | |
| port_scan | 5 | 5/5 | 0.98 [0.73–1.59] | 0.03 | |
| syn_flood | 5 | 5/5 | 4.66 [3.61–5.64] | 0.10 | |
| mac_flood | 5 | 5/5 | 1.98 [1.74–2.65] | 0.06 | 포트 단위 차단(packet_in 입구 포트, `sdn/portwatch.py`) |
| dhcp_starve | 5 | 5/5 | 1.84 [1.62–1.99] | 0.12 | 포트 단위 차단(packet_in 입구 포트, `sdn/portwatch.py`) |

## 비고

- `mac_flood`·`dhcp_starve`: 위조 MAC으로 MAC→포트 표에 없음. `sdn/portwatch.py`가 packet_in 입구 포트로 차단 대상을 결정(12/7 측정). 포트 단위 차단이므로 같은 포트에 다른 호스트가 있으면 함께 막힌다(실험망은 포트당 1대).
- `mac_flood_slow`·`dhcp_starve_slow`: 오프라인 평가 데이터로 차단 기록 없음.
- 슬로우·혼합 변형(port_scan_slow, mixed_attack 계열): 탐지 0/10으로 차단 없음.
- 6종 모두 탐지→차단 ≤ 0.12s.
