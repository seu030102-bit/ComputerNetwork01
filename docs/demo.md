# 데모 리허설과 영상 촬영 대본 (P1, 14주차)

발표 흐름: **공격 재현 → 탐지 → 자동 차단 → 규칙이 놓치는 공격 → 그 공격을 AI가 탐지·차단**.
AI 장면(5)은 `--ai`로 실행합니다. README의 "사전 차단"은 아래
[추가 장면](#추가-장면-확인된-뒤에만-넣기) 조건이 충족된 뒤에 넣습니다.

## 1. 촬영 전 점검

```bash
cd ~/ComputerNetwork01
export PYTHONPATH=$PWD
sudo python3 env/selfcheck.py                 # 전부 [OK]
python3 -m unittest discover -s tests         # 전부 OK
sudo python3 env/rehearsal.py                 # 발표용 장면 전부 "통과"
sudo python3 env/rehearsal.py --repeat 3      # 촬영 전날: 흔들리는 장면 찾기
python3 -m venv .venv-model
.venv-model/bin/python -m pip install -r model/requirements-demo.txt
PYTHON=.venv-model/bin/python bash model/build_demo_model.sh  # AI 장면용 모델
sudo python3 env/rehearsal.py --set ai --repeat 3   # AI 장면 3회 (장면당 약 1분 30초)
```

- [x] 2026-12-21 팀 WSL: `--set all` 8/8 통과 (`eval/results/w15/rehearsal_all.md`)
- [x] AI 장면(`dhcp_starve_slow`): 2026-12-26 팀 WSL 5/5 통과 (`eval/results/w15/live_repeat_20261226_stats.md`). 12월 21일에는 1/3이었음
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

명령은 `sudo ./run_demo.sh <시나리오> --live --controller=remote --no-model`.
장면 5만 AI를 켭니다: `sudo ./run_demo.sh dhcp_starve_slow --ai --controller=remote`
(`--ai`는 `--live`를 포함하고, 실험 중 `model/live_infer.py`가 같은 특징 파일을 읽어 바로 판정합니다).
장면당 약 1분(워밍업 10초 + 공격 20~60초 + 정리). AI 장면은 공격이 60초라 약 1분 30초.

| # | 시나리오 | 화면에서 보여 줄 것 | 말할 내용 |
|---|---|---|---|
| 0 | (없음) | 토폴로지 그림 (`env/README.md`) | 격리된 가상 LAN. h4가 공격자, gw·dhcp가 필수 장비 |
| 1 | `arp_spoof` | 대시보드에 경보 → `actions.jsonl`에 block | ARP는 인증이 없어 게이트웨이를 사칭할 수 있음. 탐지 즉시 공격자 포트 차단 |
| 2 | `dhcp_rogue` | 경보의 공격자 MAC, 차단 기록 | 등록되지 않은 DHCP 서버의 응답을 근거로 판정 |
| 3 | `syn_flood` | 경보와 차단 | L4 공격도 같은 흐름으로 대응 |
| 4 | `port_scan_slow` | 공격 시작 약 23초 뒤 경보와 차단 | 0.5초에 한 포트씩 두드려 짧은 창의 임계치를 피함. 60초 누적으로 잡음 |
| 5 | `dhcp_starve_slow` (`--ai`) | 규칙 경보는 **없고** AI 경보만 → 잠시 뒤 `actions.jsonl`에 포트 block | 느리게 보내 규칙의 임계치를 피하는 DHCP 고갈. 실시간 AI가 탐지하고 같은 SDN 경로로 차단. AI는 회피 공격까지 학습한 모델 |
| 6 | `dns_spoof` 또는 `http_flood` | 경보와 차단 | 웹 계층 공격도 같은 흐름으로 대응 |
| 7 | `multi_two_arp` | 스위치 s2와 s3에서 공격자 2명이 각각 차단되고, 끝에 "정상 통신 확인 5/5" | 스위치 3대. 공격자가 직접 연결된 포트만 막아 나머지 통신은 유지 |
| 8 | 대시보드 | 실험 중 "지금 차단 중"에서 **차단 해제** 버튼. `--clip`으로 돌렸으면 패킷 내려받기 | 관리자가 판단해 풀 수 있음. 공격이 계속되면 다시 막음 |
| 9 | (없음) | 성능표·대응 시간표 | 공격별 탐지율, 오탐, 탐지·차단 시간 |

장면 9의 표는 `eval/results/`의 최종 결과를 사용합니다. 반복 수집 결과가 확정되기 전에는
1회 실행 수치를 발표 수치로 쓰지 않습니다.

### 장면에서 말할 때 주의

- **AI 장면(5)**: 오프라인 근거는 `model/results/w15_ctx.md`(dhcp_starve_slow 규칙 0/3, AI 3/3·오탐 0).
  모델은 회피 공격까지 학습한 `rf_w15_ctx`(15주차 배포, 이전 `rf_w14_seen`)라, "숨는 공격을 AI가 전부 잡는다"고 말하지 않습니다.
  AI는 학습하지 않은 회피 유형을 놓칩니다(`model/results/w15_ctx_unseen.md`의 port_scan_slow·mixed_attack 0/3). 실시간에서는 규칙의 60초 누적이 이 둘을 막았습니다(부록 Q).
- 등록되지 않은 MAC의 DHCP 고갈 판정은 처음 보는 MAC이 60초에 3개 이상일 때만 냅니다. 그래서 AI 탐지가 1초대가 아니라 3.5초 안팎입니다(부록 Q).
- AI 경보는 공격별 임계치(`model/thresholds_w15.json`, 모두 0.95) 이상일 때만 납니다. 터미널의 "임계치 0.5"는 기본값 표시입니다.
- AI 장면의 탐지는 3.5초 안팎이고 **차단은 그보다 몇 초 늦습니다**(8.6초 안팎). 정상 기기의 재요청과 구분하려고 6초를 기다리기 때문입니다
  (`sdn/portwatch.py`, `eval/results/w15/dhcp_join.md`). 리허설 표의 탐지·차단 시간을 그대로 말합니다.
- 장면 4(`port_scan_slow`)는 규칙의 60초 누적으로 잡는 장면입니다. "AI가 잡는다"고 말하지 않습니다.
- `mac_flood_slow`는 실행 환경에 따라 규칙도 잡으므로 AI 장면으로 쓰지 않습니다(리허설이 "규칙이 탐지함"으로 실패 처리).
- 차단은 **경보가 난 뒤**에 설치되는 사후 차단입니다. 그 전에 지나간 패킷은 막지 못합니다.
- 차단된 대상의 반복 경보는 `live.py`가 억제하고 `alerts_suppressed.jsonl`에만 남깁니다
  (`run_demo.sh --live --controller=remote`). 대시보드에는 경보가 한 번 보이는 것이 정상입니다.
- 가짜 MAC을 쓰는 `mac_flood`·`dhcp_starve`는 경보에 MAC·포트가 없어서, 컨트롤러가 최근 packet_in에서
  위조 MAC이 몰린 입구 포트를 찾아 그 포트를 차단합니다(`sdn/portwatch.py`, 12/7 5회씩 10/10 차단).
  차단은 포트 단위라 그 포트의 모든 트래픽이 막힙니다. 근거가 약하면(위조 MAC 10개 미만, DHCP는 버려진 MAC 3개 미만) 차단하지 않습니다.

## 4. 추가 장면 (확인된 뒤에만 넣기)

| 장면 | 넣는 조건 |
|---|---|
| 사전 차단: 위조 ARP가 처음부터 막힘 | 사전 차단이 `main`에 머지되고, 정상 통신 뒤의 위조 ARP와 게이트웨이 선점 상황까지 라이브로 확인 |
| 규칙이 놓친 공격을 AI가 탐지 | 장면 5로 반영됨. 촬영 전 `--set ai --repeat 3` 전부 통과 |
| LLM 분석가 설명 | `llm/analyst.py`가 Gemini API로 경보 한 건의 설명·근거·권고를 만듦. **실제 응답 검증 후에만** 영상에 넣음 (`eval/results/w14/llm_demo.md`의 작성자가 `llm`인지 확인) |

## 5. 촬영과 대안

- 장면별로 **따로 녹화**합니다. 한 장면이 실패해도 그 장면만 다시 찍으면 됩니다.
- 녹화: Windows `Win + Alt + R`(Xbox Game Bar) 또는 OBS.
- 장면마다 사용한 실험 폴더 이름을 적어 둡니다(질문 대비).
- 발표 때 라이브가 실패하면 녹화 영상을 재생합니다. 영상 파일은 USB와 클라우드 두 곳에 둡니다.
- 영상은 용량이 크므로 저장소에 올리지 않습니다.
