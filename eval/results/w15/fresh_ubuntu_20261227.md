# 새 Ubuntu에서 재현 확인 (2026-12-27)

팀 PC의 WSL2에 **아무것도 설치하지 않은 Ubuntu 24.04.5**를 새로 만들고, `env/README.md`, `model/README.md`, `dashboard/README.md`에 적힌
명령만으로 설치하고 실행했다. PC와 커널은 기존 실험 환경과 같으므로 다른 PC에서의 재현까지 확인한 것은 아니다.

## 찾아서 고친 것

| 문제 | 고친 것 |
|---|---|
| `openvswitch-testcontroller`가 설치 목록에 없어 `selfcheck.py`가 오류로 멈춤 | 목록에 추가하고, 자체 점검이 이 프로그램을 확인 |
| `python3-venv`가 없어 AI 모델과 대시보드용 가상환경을 만들지 못함 | 목록에 추가 |
| 설치 중 `iperf3` 자동 시작 여부를 묻는 화면에서 멈춤 | README에 안내 추가 |

기존 실험 PC에는 두 패키지가 이미 있어서 드러나지 않았다. 아래는 고친 뒤(`17cedca`)의 결과다.

## 결과

| 확인 | 결과 |
|---|---|
| `env/selfcheck.py` | 모두 OK |
| 단위 테스트 | 440개 통과 (1개 건너뜀) |
| AI 모델 만들기 | 임계치가 저장소 값과 일치 |
| `rehearsal.py --set all` / `--set ai` | 8/8, 1/1 통과 |
| `rehearsal.py --set web` / `--set multi --only multi_two_arp` | 4/4, 1/1 통과 |
| `integration_test.sh` 기본 시나리오 12종 (세 번에 나눠 실행) | 12/12 통과 |

장면별 1회씩이라 시간의 분포를 말할 수는 없다. 반복 측정은 `live_repeat_20261226_stats.md`와 `ext_scenes_20261226.md`를 본다.

| 장면 | 탐지 (초) | 차단 (초) |
|---|---:|---:|
| arp_spoof | 1.57 | 1.67 |
| mac_flood | 1.43 | 1.62 |
| dhcp_starve | 1.71 | 2.11 |
| dhcp_rogue | 1.70 | 1.87 |
| port_scan | 0.75 | 0.91 |
| syn_flood | 4.54 | 4.54 |
| port_scan_slow | 23.77 | 23.85 |
| mac_flood_slow | 4.71 | 4.89 |
| dhcp_starve_slow (AI) | 1.94 | 8.83 |
| dns_spoof | 1.39 | 1.51 |
| dns_spoof_slow | 1.52 | 1.59 |
| http_flood | 1.09 | 1.12 |
| http_flood_slow | 4.50 | 4.70 |
| multi_two_arp | 1.45 | 1.49 |
