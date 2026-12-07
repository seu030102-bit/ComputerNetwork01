# 13주차 반복 수집 결과와 데모 리허설 (P1, 2026-12-01)

## 데이터

- 공격 시나리오 14종 × 10회 = 140개 + 정상 6개(총 60.3분) = **146개 실험**
- 라벨 검증(`capture/verify.py`): **실패 0개**, 경고 31개 실험
- 실험마다 정상 트래픽 시드가 다름(146개 모두 서로 다름, `meta.json`의 `notes`)
- 수집·리허설 코드 기준: `main` 7c09bc0(PR #12까지) + 이 브랜치. PR #15의 특징 계산은
  기존 데이터에서 바이트 단위로 같다고 적혀 있음
- 실행: `capture/collect.py`. 메모리 부족으로 두 번 중단되어 남은 분량만 이어서 수집했고,
  중간에 끊긴 실험 폴더 2개는 데이터에서 뺌
- 공유 파일: `datasets/w13_lab.tar.gz` (meta, labels, features, 규칙 경보. pcap 제외)

```bash
tar xzf datasets/w13_lab.tar.gz        # → data/w13_runs/<run_id>/
python3 eval/report.py data/w13_runs/*/ --week w13_collect
```

## 규칙 탐지기 결과 (시나리오별 10회)

탐지 = 맞는 경보가 1개 이상 난 실험. 탐지 시간 = 공격 시작 → 첫 맞은 경보(중앙값, 오프라인 판정).

| 시나리오 | 공격 | 탐지 | 탐지 시간(s) | 최소–최대(s) | 차단 대상 |
|---|---|---|---|---|---|
| arp_spoof | arp_spoof | 10/10 | 1.19 | 0.99–1.38 | 있음 |
| arp_spoof_slow | arp_spoof | 10/10 | 1.25 | 1.00–1.61 | 있음 |
| mixed_arp_spoof | arp_spoof | 10/10 | 1.10 | 1.05–1.48 | 있음 |
| dhcp_rogue | dhcp_rogue | 10/10 | 1.12 | 0.67–1.21 | 있음 |
| port_scan | port_scan | 10/10 | 0.41 | 0.20–1.17 | 있음 |
| port_scan_slow | port_scan | **0/10** | - | - | - |
| mixed_attack | port_scan | **0/10** | - | - | - |
| syn_flood | syn_flood | 10/10 | 1.35 | 1.12–2.25 | 있음 |
| syn_flood_slow | syn_flood | 10/10 | 7.98 | 3.58–9.19 | 있음 |
| mixed_syn_flood | syn_flood | 10/10 | 4.15 | 3.43–8.15 | 있음 |
| mac_flood | mac_flood | 10/10 | 1.25 | 1.14–3.32 | **없음** |
| mac_flood_slow | mac_flood | **0/10** | - | - | - |
| dhcp_starve | dhcp_starve | 10/10 | 1.23 | 1.04–1.95 | **없음** |
| dhcp_starve_slow | dhcp_starve | **0/10** | - | - | - |

- 공격 실험 140개 중 100개 탐지. 놓친 40개는 4개 시나리오에 몰려 있고 각 시나리오에서 10회 모두 놓침.
- **오탐 0건**: 정상 실험 60.3분, 공격 실험의 정상 구간 모두. 공격 종류·공격자를 잘못 짚은 경보도 0건.
- 위 표는 규칙 탐지기만의 결과. **AI는 이 데이터로 아직 평가하지 않음.**

## 데모 리허설 (실시간 캡처 → 차단, 장면당 1회)

| 장면 | 기대 | 판정 | 탐지(s) | 차단(s) |
|---|---|---|---|---|
| arp_spoof | 차단 | 통과 | 0.95 | 1.04 |
| dhcp_rogue | 차단 | 통과 | 1.25 | 1.31 |
| syn_flood | 차단 | 통과 | 2.83 | 2.94 |
| port_scan | 차단 | 통과 | 0.90 | 1.09 |
| mac_flood | 차단 | **실패** (차단 없음) | 1.78 | - |
| dhcp_starve | 차단 | **실패** (차단 없음) | 1.94 | - |
| port_scan_slow | 회피 | 통과 (경보 없음) | - | - |
| mac_flood_slow | 회피 | 통과 (경보 없음) | - | - |

발표용 장면(`--set show`) 4개는 모두 통과. 대시보드 화면 표시는 확인하지 않음.

PR #15까지 머지된 `main`(c0a8cbe) 위에서 같은 장면을 한 번 더 실행해도 판정이 같았음
(show 4/4, 전체 6/8). 반복 경보 억제로 차단에 성공한 장면의 경보는 1개이고, 탐지/차단(초)은
arp_spoof 1.60/1.71, dhcp_rogue 1.03/1.11, syn_flood 4.46/4.50, port_scan 1.52/1.59.
장면당 1회라 위 표와의 차이는 의미를 두지 않음.

## 팀 확인 사항

- **P2·P4 — 가짜 MAC 공격 차단**: `capture/features.py`는 입력 포트를 출발지 MAC으로 찾으므로
  meta에 없는 MAC은 `sw`·`port`가 비고, `sdn/policy.py`는 MAC과 port가 모두 없으면 차단하지 않음.
  단위 테스트는 port를 직접 넣어 통과함. 방법 후보: 스위치 포트별 캡처, 또는 컨트롤러의
  packet-in에서 포트를 확인.
  PR #15에서 P2도 같은 현상(`mac_flood`)을 확인했고 스위치 포트(s1-ethN)별 캡처를 제안함.
- **P2·P3 — 라벨 구간**: `port_scan_slow` 10개는 공격 흔적이 라벨 시작보다 약 30초 늦게 시작하고
  약 15초 일찍 끝남(흔적 없는 공격 창이 생김). `arp_spoof_slow`·`mixed_arp_spoof`도 흔적이
  라벨 끝보다 몇 초 일찍 끝남.
  → 12/7 보정: `port_scan_slow`는 nmap `-T1`(프로브 간격 15초) 때문에 62초 중 SYN이 2번뿐. 데이터셋을 만들 때
  라벨을 실제 흔적 구간으로 줄이도록 `capture/label.py`를 고침(원본 `labels.jsonl`은 그대로, `--no-trim`으로 끌 수 있음).
- **P3·P5 — 회피 비교**: 규칙이 놓친 `port_scan_slow`, `mixed_attack`, `mac_flood_slow`,
  `dhcp_starve_slow` 40개 실험이 규칙 vs AI 비교의 대상.
- 같은 토폴로지와 같은 공격 설정의 반복이므로, 10회 모두 같은 결과인 것을 다른 망에서도
  같다는 근거로 쓸 수 없음. 공격자는 항상 h4.
