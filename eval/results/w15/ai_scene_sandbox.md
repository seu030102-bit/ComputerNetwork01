# AI 장면 샌드박스 측정 (`dhcp_starve_slow --ai`)

**팀 VM(WSL2)에서 잰 값이 아닙니다.** 아래는 Claude 샌드박스에서 `run_demo.sh --ai`를 돌려 본 기록입니다.
팀 WSL의 `rehearsal.py --set ai --repeat 3` 결과는 `eval/results/w15/rehearsal_ai.md`와
`eval/results/w15/live_wsl.md`에 있습니다. 보고서 6절은 그 팀 VM 수치를 씁니다.

- 환경: Ubuntu 24.04 VM, 외부 연결이 없는 별도 네트워크 네임스페이스, Open vSwitch 사용자 공간 데이터패스(`datapath=user`), scikit-learn 1.7.2
- 코드: main + PR #29 (`run_demo.sh --ai`). 모델 `rf_w14_seen`(`model/build_demo_model.sh`), 공격별 임계치 0.95
- 명령: `sudo ./run_demo.sh dhcp_starve_slow --ai --controller=remote`. 판정은 `rehearsal.py --set ai`와 같은 기준
  (공격 중 규칙 경보 0건, AI 경보 있음, 공격자 포트 차단 `ok=true`)

| 실행 | 규칙 경보 | AI 경보 | 탐지 (초) | 차단 (초) |
|---|---|---|---|---|
| 1 | 0 | 3 | 1.55 | 21.66 |
| 2 | 0 | 2 | 1.58 | 11.58 |
| 3 | 0 | 2 | 1.54 | 11.74 |
| 4 | 0 | 2 | 1.56 | 11.62 |

탐지는 1.5초대로 안정적이지만 차단은 11~22초로 늦습니다. 느린 DHCP 고갈은 가짜 MAC이 천천히 나타나서
`sdn/portwatch.py`가 포트를 막는 데 필요한 10개가 모일 때까지 기다리기 때문입니다 (빠른 `dhcp_starve`는 1.84초, 5/5).

## 같은 코드의 회귀 확인 (AI 없이, 각 1회)

| 장면 | 탐지 (초) | 차단 (초) |
|---|---|---|
| arp_spoof | 1.51 | 1.57 |
| dhcp_rogue | 1.50 | 1.57 |
| syn_flood | 1.49 | 1.64 |

## 알려진 한계

- 각 4회 이하이고 환경이 다릅니다. 팀 VM의 같은 장면 측정(`eval/results/w14/response_time.md`)과 직접 비교하지 마세요.
- `port_scan_slow --ai`는 이 환경에서 1회 실행했는데 AI 경보가 나오지 않았습니다 (오프라인 held-out은 3/3, `model/results/w14_seen.md`).
  그래서 `docs/demo.md`는 장면 4에서 "AI가 잡는다"고 말하지 않도록 적어 두었습니다.
- `mac_flood_slow`는 이 환경에서 규칙도 경보를 냈습니다(AI 장면으로 부적합).
