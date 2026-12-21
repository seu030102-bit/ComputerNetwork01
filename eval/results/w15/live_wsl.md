# 15주차 팀 WSL 실측 (2026-12-21)

환경: Windows WSL2 Ubuntu-24.04, 저장소 `/mnt/c/Users/seu03/ComputerNetwork01`, main `9daa3b6`.
단위 테스트·리허설 `--set all`은 시스템 `python3`(scikit-learn 1.4.1.post1)로 돌렸다.
AI 장면은 `rf_w14_seen`을 scikit-learn 1.7.2로 만든 뒤, 같은 버전으로 `--set ai --repeat 3`을 돌렸다.
원본 실험 폴더는 `data/`라서 저장소에 올리지 않는다. 아래 표가 그 실행의 판정 기록이다.

## 요약

| 확인 | 결과 |
|---|---|
| `python3 -m unittest discover -s tests` | 345개 통과, 1개 skip |
| `sudo python3 env/selfcheck.py` | 전부 OK (DHCP OFFER 포함) |
| DHCP ACK → 대응표 | 통과. 컨트롤러 로그 `binding DHCP ACK 10.0.0.101 -> 00:00:00:00:00:01` |
| `sudo python3 sdn/preblock_check.py` | 12/12 PASS |
| `arp_spoof --live --controller=remote` | 경보 1건, `pre_drop` 후 `block` |
| `rehearsal.py --set all` | **8/8 통과** |
| `rehearsal.py --set ai --repeat 3` | **1/3 통과**. 규칙은 3회 모두 경보 없음. AI는 3회 모두 탐지. 차단은 1회만 성공 |
| LLM 분석가 실제 Claude 응답 | 이 PC에 Claude 키가 없어 미검증. `eval/results/w14/llm_demo.md`는 템플릿 7건 |
| LLM `--llm` Cursor SDK | 샘플 창 3/3은 `detector=llm`. 라이브 `arp_spoof` 1회는 LLM 경보 0건. 자세한 표는 `eval/results/w15/llm_live.md` |
| LLM `--llm` Gemini | `arp_spoof`에서 `detector=llm` 경보와 공격자 `block ok=true`. `arp_spoof_unblock`에서 공격 종료 뒤 `unblock ok=true`. 자세한 표는 `eval/results/w15/llm_live.md` |
| 데모 영상 | 추가 계획 이후로 미룸 |

## 리허설 `--set all` (1회)

| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 실험 폴더 |
|---|---|---|---|---|---|---|
| arp_spoof | block | 통과 | 1 | 1.64 | 1.69 | data/runs/20261221-100501-arp_spoof |
| mac_flood | block | 통과 | 2 | 2.92 | 2.94 | data/runs/20261221-100603-mac_flood |
| dhcp_starve | block | 통과 | 3 | 6.78 | 6.89 | data/runs/20261221-100654-dhcp_starve |
| dhcp_rogue | block | 통과 | 1 | 2.81 | 2.91 | data/runs/20261221-100806-dhcp_rogue |
| port_scan | block | 통과 | 1 | 1.73 | 1.87 | data/runs/20261221-100910-port_scan |
| syn_flood | block | 통과 | 1 | 5.15 | 5.32 | data/runs/20261221-100941-syn_flood |
| port_scan_slow | evade | 통과 | 0 | - | - | data/runs/20261221-101032-port_scan_slow |
| mac_flood_slow | evade | 통과 | 0 | - | - | data/runs/20261221-101224-mac_flood_slow |

통과 8 / 8.

`dhcp_starve` 이번 1회는 탐지 6.78초·차단 6.89초로, 14주차 5회 평균(탐지 1.72초, 차단 1.84초)보다 늦다.
그래도 규칙 경보와 포트 차단(`in_port=4`)은 설치됐다.

## 리허설 `--set ai` (3회)

| 실행 | 규칙 경보 | AI 경보 | 탐지(초) | 차단(초) | 판정 | 실험 폴더 |
|---|---|---|---|---|---|---|
| 1 | 0 | 6 | 6.88 | - | 실패 (차단 없음) | data/runs/20261221-101617-dhcp_starve_slow |
| 2 | 0 | 4 | 112.57 | - | 실패 (차단 없음) | data/runs/20261221-101902-dhcp_starve_slow |
| 3 | 0 | 3 | 2.71 | 23.00 | 통과 | data/runs/20261221-102155-dhcp_starve_slow |

통과 1 / 3.

3회 모두 규칙 경보는 없었고 AI 경보는 났다. 실패한 두 번은 컨트롤러가
`구간 경보 …: 위조 MAC 집중 포트를 못 찾음`으로 포트 차단을 건너뛰었다.
`dhcp_starve_slow`는 초당 1패킷이라 `sdn/portwatch.py`의 10초·위조 MAC 10개 조건에 가깝다.
2회차는 특징 기록 지연이 커져 경보가 공격 종료 뒤에 쓰였고, 그때는 lookback 안의 위조 MAC이 부족했다.
저장소가 `/mnt/c`에 있어 I/O가 느린 점도 2회차 지연과 맞는다.

샌드박스 4회 측정(`eval/results/w15/ai_scene_sandbox.md`)은 4/4 차단이었다.
팀 WSL 숫자는 위 표가 기준이다.

## 사전 차단·DHCP

- DHCP 확인: Mininet + dnsmasq 풀 `10.0.0.100–150`, h1이 Scapy로 DISCOVER/REQUEST.
  컨트롤러 로그 `binding DHCP ACK 10.0.0.101 -> 00:00:00:00:00:01`.
- `preblock_check.py` 12항목: forged_reply, forged_request, attacker_first, body_forge,
  expiry, unblock_port, unblock_mac_then_stay_free, pre_drop_unblock,
  segment_mac_flood, segment_dhcp_starve, segment_alert_without_flood, infra_not_blocked.
- 별도 `arp_spoof` 라이브(`data/runs/20261221-095352-arp_spoof`):
  공격 시작 후 약 1.23초에 `pre_drop`, 약 1.69초에 `block`.

## 재현

```bash
export PYTHONPATH=$PWD
python3 -m unittest discover -s tests
sudo python3 env/selfcheck.py
sudo python3 sdn/preblock_check.py
sudo python3 env/rehearsal.py --set all
# AI 장면: scikit-learn 1.7.2
bash model/build_demo_model.sh
sudo python3 env/rehearsal.py --set ai --repeat 3
```
