# 데모 리허설과 영상 촬영 대본 (P1, 14주차)

발표 흐름: **공격 재현 → 탐지 → 자동 차단 → 규칙이 놓치는 공격**.
README의 흐름에 있는 "사전 차단"과 "숨는 공격도 AI가 잡음"은 아래
[추가 장면](#추가-장면-확인된-뒤에만-넣기) 조건이 충족된 뒤에 넣습니다.

## 1. 촬영 전 점검

```bash
cd ~/ComputerNetwork01
export PYTHONPATH=$PWD
sudo python3 env/selfcheck.py                 # 전부 [OK]
python3 -m unittest discover -s tests         # 전부 OK
sudo python3 env/rehearsal.py                 # 발표용 장면 전부 "통과"
sudo python3 env/rehearsal.py --repeat 3      # 촬영 전날: 흔들리는 장면 찾기
```

- [ ] 리허설 결과표(`data/demo_logs/rehearsal-*.md`)가 전부 통과
- [ ] 다른 Mininet 실험·수집이 돌고 있지 않음 (`run.py`는 시작할 때 Mininet을 정리함)
- [ ] 노트북 전원 연결, 절전 해제, 알림 끄기
- [ ] 화면에 디스코드 웹훅 URL, API 키, 개인 정보가 보이지 않음
- [ ] 터미널 글자 크기 확대

## 2. 화면 배치

| 위치 | 내용 | 명령 |
|---|---|---|
| 왼쪽 | 데모 터미널 | 아래 장면별 명령 |
| 오른쪽 | 대시보드 (자동 갱신 ON, 5초 이하) | `~/.venvs/dash/bin/streamlit run dashboard/app.py` |
| 아래(선택) | 차단 규칙 확인 | `sudo watch -n1 'ovs-ofctl -O OpenFlow13 dump-flows s1 \| grep priority=100'` |

`sudo`로 만든 실험 폴더를 대시보드가 읽지 못하면 폴더 권한을 먼저 확인합니다.

## 3. 장면 대본

명령은 모두 `sudo ./run_demo.sh <시나리오> --live --controller=remote --no-model`.
장면당 약 1분(워밍업 10초 + 공격 20~60초 + 정리).

| # | 시나리오 | 화면에서 보여 줄 것 | 말할 내용 |
|---|---|---|---|
| 0 | (없음) | 토폴로지 그림 (`env/README.md`) | 격리된 가상 LAN. h4가 공격자, gw·dhcp가 필수 장비 |
| 1 | `arp_spoof` | 대시보드에 경보 → `actions.jsonl`에 block | ARP는 인증이 없어 게이트웨이를 사칭할 수 있음. 탐지 즉시 공격자 포트 차단 |
| 2 | `dhcp_rogue` | 경보의 공격자 MAC, 차단 기록 | 등록되지 않은 DHCP 서버의 응답을 근거로 판정 |
| 3 | `syn_flood` | 경보와 차단 | L4 공격도 같은 흐름으로 대응 |
| 4 | `port_scan_slow` | 경보가 **없는** 대시보드 | 느리게 보내면 임계치 규칙을 피함. AI 비교가 필요한 이유 |
| 5 | (없음) | 성능표·대응 시간표 | 공격별 탐지율, 오탐, 탐지·차단 시간 |

장면 5의 표는 `eval/results/`의 최종 결과를 사용합니다. 반복 수집 결과가 확정되기 전에는
1회 실행 수치를 발표 수치로 쓰지 않습니다.

### 장면에서 말할 때 주의

- 차단은 **경보가 난 뒤**에 설치되는 사후 차단입니다. 그 전에 지나간 패킷은 막지 못합니다.
- 차단된 대상의 반복 경보는 `live.py`가 억제하고 `alerts_suppressed.jsonl`에만 남깁니다
  (`run_demo.sh --live --controller=remote`). 대시보드에는 경보가 한 번 보이는 것이 정상입니다.
- 가짜 MAC을 쓰는 `mac_flood`·`dhcp_starve`는 **탐지만 되고 차단되지 않습니다**
  (2026-12-01 리허설에서 확인). 미러 캡처는 입력 포트를 알 수 없어 포트를 출발지 MAC으로
  찾는데(`capture/features.py`), 가짜 MAC은 표에 없어 경보의 `port`가 비어 있습니다.
  해결되기 전에는 이 두 공격을 차단 장면에 넣지 않습니다.

## 4. 추가 장면 (확인된 뒤에만 넣기)

| 장면 | 넣는 조건 |
|---|---|
| 사전 차단: 위조 ARP가 처음부터 막힘 | 사전 차단이 `main`에 머지되고, 정상 통신 뒤의 위조 ARP와 게이트웨이 선점 상황까지 라이브로 확인 |
| 규칙이 놓친 공격을 AI가 탐지 | 같은 실험에 대한 AI 결과가 반복 실행으로 확인됨 (학습에 쓰지 않은 실험) |
| LLM 분석가 설명 | `llm/analyst.py`로 경보 한 건의 설명·근거·권고를 보여 줌. **지금은 템플릿 출력**(`eval/results/w14/llm_demo.md`)이며 실제 LLM 호출은 검증 전. 영상에서 "LLM이 썼다"고 말하려면 `--llm`으로 실제 응답을 확인한 뒤에만 |

## 5. 촬영과 대안

- 장면별로 **따로 녹화**합니다. 한 장면이 실패해도 그 장면만 다시 찍으면 됩니다.
- 녹화: Windows `Win + Alt + R`(Xbox Game Bar) 또는 OBS.
- 장면마다 사용한 실험 폴더 이름을 적어 둡니다(질문 대비).
- 발표 때 라이브가 실패하면 녹화 영상을 재생합니다. 영상 파일은 USB와 클라우드 두 곳에 둡니다.
- 영상은 용량이 크므로 저장소에 올리지 않습니다.
