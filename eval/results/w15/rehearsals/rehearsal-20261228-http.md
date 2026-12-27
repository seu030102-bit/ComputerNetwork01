# HTTP 플러드 지속 조건 뒤 실시간 재시험 (12월 28일 01:38~03:23)

부록 R 5절. 이 브랜치의 코드(HTTP 플러드는 기준을 넘은 창이 10초에 5개 / 30초에 4개일 때만)로 걸었다. LAB_NO_PCAP=1.
mixed 묶음은 회피 공격을 학습하지 않은 모델(rf_w15_ctx_unseen, model/thresholds_w15_unseen.json)로, 나머지는 배포 모델(rf_w15_ctx)로 돌렸다.
mixed의 첫 실험(02:01) 뒤 PC가 약 50분 절전했다. 그 실험의 공격(63초)은 절전 전에 끝났다.

## (web × 5)

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| dns_spoof | block | 통과 | 1 | 1.47 | 1.58 | - | data/runs/20261228-013800-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 1.44 | 1.63 | - | data/runs/20261228-013857-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 5.42 | 5.58 | - | data/runs/20261228-014028-http_flood |
| http_flood_slow | block | 통과 | 1 | 20.94 | 21.02 | - | data/runs/20261228-014115-http_flood_slow |
| dns_spoof | block | 통과 | 1 | 1.37 | 1.40 | - | data/runs/20261228-014242-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 1.48 | 1.59 | - | data/runs/20261228-014338-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 5.48 | 5.53 | - | data/runs/20261228-014508-http_flood |
| http_flood_slow | block | 통과 | 1 | 21.03 | 21.23 | - | data/runs/20261228-014556-http_flood_slow |
| dns_spoof | block | 통과 | 1 | 1.51 | 1.62 | - | data/runs/20261228-014722-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 1.34 | 1.50 | - | data/runs/20261228-014818-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 5.47 | 5.56 | - | data/runs/20261228-014949-http_flood |
| http_flood_slow | block | 통과 | 1 | 20.43 | 20.48 | - | data/runs/20261228-015035-http_flood_slow |
| dns_spoof | block | 통과 | 1 | 1.08 | 1.25 | - | data/runs/20261228-015202-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 1.46 | 1.46 | - | data/runs/20261228-015258-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 5.47 | 5.53 | - | data/runs/20261228-015428-http_flood |
| http_flood_slow | block | 통과 | 1 | 21.13 | 21.25 | - | data/runs/20261228-015515-http_flood_slow |
| dns_spoof | block | 통과 | 1 | 1.42 | 1.46 | - | data/runs/20261228-015641-dns_spoof |
| dns_spoof_slow | block | 통과 | 1 | 1.41 | 1.46 | - | data/runs/20261228-015737-dns_spoof_slow |
| http_flood | block | 통과 | 1 | 5.45 | 5.61 | - | data/runs/20261228-015907-http_flood |
| http_flood_slow | block | 통과 | 1 | 20.43 | 20.58 | - | data/runs/20261228-015953-http_flood_slow |

통과 20 / 20

## (mixed × 5) — 모델 rf_w15_ctx_unseen

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| mixed_attack | block | 통과 | 1 | 14.56 | 14.66 | - | data/runs/20261228-020120-mixed_attack |
| mixed_syn_flood | block | 통과 | 1 | 5.48 | 5.59 | - | data/runs/20261228-025636-mixed_syn_flood |
| mixed_arp_spoof | block | 통과 | 1 | 1.49 | 1.65 | - | data/runs/20261228-025803-mixed_arp_spoof |
| mixed_attack | block | 통과 | 1 | 14.47 | 14.66 | - | data/runs/20261228-025934-mixed_attack |
| mixed_syn_flood | block | 통과 | 1 | 6.13 | 6.20 | - | data/runs/20261228-030102-mixed_syn_flood |
| mixed_arp_spoof | block | 통과 | 1 | 6.44 | 6.57 | - | data/runs/20261228-030230-mixed_arp_spoof |
| mixed_attack | block | 통과 | 1 | 14.39 | 14.56 | - | data/runs/20261228-030400-mixed_attack |
| mixed_syn_flood | block | 통과 | 1 | 5.43 | 5.48 | - | data/runs/20261228-030531-mixed_syn_flood |
| mixed_arp_spoof | block | 통과 | 1 | 1.45 | 1.48 | - | data/runs/20261228-030700-mixed_arp_spoof |
| mixed_attack | block | 통과 | 1 | 14.50 | 14.65 | - | data/runs/20261228-030830-mixed_attack |
| mixed_syn_flood | block | 통과 | 1 | 6.13 | 6.28 | - | data/runs/20261228-031000-mixed_syn_flood |
| mixed_arp_spoof | block | 통과 | 1 | 1.44 | 1.57 | - | data/runs/20261228-031128-mixed_arp_spoof |
| mixed_attack | block | 통과 | 1 | 14.43 | 14.63 | - | data/runs/20261228-031259-mixed_attack |
| mixed_syn_flood | block | 통과 | 1 | 6.09 | 6.17 | - | data/runs/20261228-031429-mixed_syn_flood |
| mixed_arp_spoof | block | 통과 | 1 | 1.43 | 1.55 | - | data/runs/20261228-031556-mixed_arp_spoof |

통과 15 / 15

## (multi × 5) — multi_dns_http만

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |
|---|---|---|---|---|---|---|---|
| multi_dns_http | block | 통과 | 2 | 5.36 | 5.41 | 정상 통신 5/5 | data/runs/20261228-031804-multi_dns_http |
| multi_dns_http | block | 통과 | 2 | 5.40 | 5.57 | 정상 통신 5/5 | data/runs/20261228-031909-multi_dns_http |
| multi_dns_http | block | 통과 | 2 | 5.39 | 5.56 | 정상 통신 5/5 | data/runs/20261228-032014-multi_dns_http |
| multi_dns_http | block | 통과 | 2 | 5.46 | 5.52 | 정상 통신 5/5 | data/runs/20261228-032118-multi_dns_http |
| multi_dns_http | block | 통과 | 2 | 5.39 | 5.54 | 정상 통신 5/5 | data/runs/20261228-032223-multi_dns_http |

통과 5 / 5

