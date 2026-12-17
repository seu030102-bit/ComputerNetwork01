# w15 대응 시간표

탐지 시간 = 공격 시작(`label.start_ts`) → 첫 맞은 경보 `ts`.
차단 시간 = 공격 시작 → 첫 `block`/`pre_drop` action `ts`.
차단 지연 = 차단 시간 − 탐지 시간.
값: 중앙값 (최소–최대). n = 탐지된 실험 수.

> **⚠ 차단 데이터 없음**: 평가 실험 폴더에 `actions.jsonl`이 없습니다.
> 차단 시간 열은 `docs/w13_collect.md` 리허설 표(장면당 1~2회)를 임시 수치로 채웁니다.
> **반복 측정 필요** — 팀장(P1)에게 `rehearsal.py --set show --repeat 3` 요청.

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

## 차단 시간 (임시: docs/w13_collect.md 리허설, 1~2회)

출처: `docs/w13_collect.md` — 리허설 표 "탐지(s)" / "차단(s)" 열. 장면당 1~2회로 통계 불가, **참고용**.

| 장면 | 탐지(s) | 차단(s) | 비고 |
|---|---|---|---|
| arp_spoof | 0.95 | 1.04 |  |
| dhcp_rogue | 1.25 | 1.31 |  |
| syn_flood | 2.83 | 2.94 |  |
| port_scan | 0.90 | 1.09 |  |
| mac_flood | 1.78 | — | 차단 불가(가짜 MAC) |
| dhcp_starve | 1.94 | — | 차단 불가(가짜 MAC) |
| port_scan_slow | — | — | 탐지 없음(회피) |
| mac_flood_slow | — | — | 탐지 없음(규칙)/차단 불가(AI) |

## 비고

- `mac_flood`·`dhcp_starve` 계열: 가짜 MAC 사용으로 `sdn/policy.py`가 포트 미상 → 차단 불가.
  규칙·AI 경보가 발생해도 SDN 차단으로 이어지지 않음 (P2·P4 과제).
- `mac_flood_slow`·`dhcp_starve_slow`: AI 탐지 성공, 단 차단 불가(같은 이유).
- 차단 성공 4개 장면(arp_spoof·dhcp_rogue·syn_flood·port_scan) 모두 탐지→차단 ≤ 0.2s.
