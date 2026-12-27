# 코드 동결 점검표 (P1, 14주차)

14주차 완료 기준: **최종 성능표와 대응 시간표 확정, README대로 따라 하면 재현됨.**
동결 뒤에는 문서와 결함 수정만 받습니다.

## 1. 동결 전에 끝낼 것

상태는 2026-12-21 팀 WSL 실측으로 갱신했습니다. 자세한 표는 `eval/results/w15/live_wsl.md`.

| 항목 | 담당 | 상태 |
|---|---|---|
| 규칙·AI·혼합 3자 비교 머지 (PR #14) | 박상언 | **머지됨** (hybrid 수정 PR #17 포함) |
| 사전 차단 머지 (PR #13) | 송정훈 | **머지됨** (수정 PR #19 포함). 2026-12-21 `preblock_check.py` 12/12 PASS |
| 공격별 10회 반복 + 정상 60분 데이터 공유 | 조현성, 김욱 | **완료** (`datasets/w13_lab.tar.gz`, PR #16) |
| `mac_flood`·`dhcp_starve` 차단 (경보에 `port`가 없음) | 김욱, 송정훈 | **해결(12/7)**. 컨트롤러가 packet_in 입구 포트로 대상을 정함(`sdn/portwatch.py`). 5회씩 차단 10/10, 실제 Mininet 시나리오 3개 통과. 한계: 포트 단위 차단 |
| 반복 데이터로 비교표 다시 만들기 (회피 공격 포함) | 박상언, 최대환 | **완료** (`eval/results/w14`, PR #21·#23) |
| 실험망 추가 학습, SHAP, 실시간 추론 | 최대환 | **머지됨** (PR #18·#23). 최종 모델 `rf_w14_seen`, 실시간은 `run_demo.sh --ai` |
| 대응 시간표 (공격 → 탐지 → 차단) | 조현성(실행) | **완료** `eval/results/w14/response_time.md` (공격별 5회, 규칙, PR #19 코드). 6종 모두 차단 5/5 (사후 차단 0.7~5.6초, mac_flood·dhcp_starve는 12/7 재측정) |
| 차단 뒤 반복 경보 처리 | 김욱 | **머지됨** (PR #15) |
| LLM 분석가 | 전원 | **머지됨** (PR #20·#25). LLM은 Gemini만 사용. 실시간 `--llm`은 `eval/results/w15/llm_live.md`. Cursor SDK 라이브는 LLM 경보 없음. Gemini로 ARP 스푸핑 탐지·차단·해제 1회 확인 |
| `dhcp_starve` 오탐 (12/6 5회 중 4회) | 김욱, 송정훈 | **수정(12/7)**. 원인: DHCP 고갈 경보가 10초 중복 억제 중일 때 같은 창이 `mac_flood` 규칙으로 흘러내려 오탐. `rules/detect.py`에서 막음(테스트 추가). 재현 실험 3개 재탐지 시 FP 0 |
| AI가 정상 DHCP 서버를 `dhcp_rogue`로 오탐 (`dhcp_starve_slow` 표 B 오탐 37 중 36) | 최대환 | **SDN 쪽 방어는 완료(12/7)**: 게이트웨이·DHCP 서버는 사후 차단에서 항상 면제(`sdn/policy.py infra_macs`). **AI 쪽은 미해결**: 특징에 '등록된 서버인가'가 없음. 제안: `dhcp_rogue` 경보 대상이 `meta.dhcp_servers`에 있으면 버리기(규칙과 같은 기준), 또는 정상 서버 OFFER 구간을 느린 속도까지 학습에 포함 |
| 느린 공격 라벨 어긋남 (`port_scan_slow` 시작 ~30초 늦고 끝 ~15초 일찍) | 김욱 | **보정(12/7)**. 원인은 nmap `-T1`(프로브 간격 15초)이라 62초 동안 SYN이 2번뿐인 것. `capture/label.py`·`model/dataset.py`가 회피 `port_scan` 라벨을 실제 흔적 구간(±2.5초)으로 줄임(`--no-trim`으로 예전 방식). SYN 없는 공격 라벨 행 1초 창 39→17, 5초 창 32→12, SYN 있는 행 20개는 유지. 원본 `labels.jsonl`·경보 채점(`eval/evaluate.py`)은 그대로. AI 표 A는 오탐 36→25로 바뀜(학습 데이터 변화에 따른 모델 변동이 섞여 있어 라벨 효과만의 값은 아님), 표 B는 변화 없음 |
| 데모 영상 녹화 | 조현성 | 대본(`docs/demo.md`)·리허설 스크립트 있음. 규칙 장면 `--set all` 8/8 통과. AI 장면 `--set ai --repeat 3`은 팀 WSL에서 1/3. 녹화는 추가 계획 이후 |

### PR #13 확인 항목 (2026-12-21, Mininet 실측 `sdn/preblock_check.py`)

2026-12-06에는 8항목, 2026-12-21에는 12항목 전부 PASS. 항목별 결과:

- [x] 학습 전달 규칙이 설치된 뒤에도 ARP가 컨트롤러에 오는가 → 우선순위 5 흐름으로 항상 옴
- [x] 고정 IP인 게이트웨이보다 공격자의 ARP 응답이 먼저 오면 → 게이트웨이를 포트까지 사전 등록, 공격자만 pre_drop
- [x] ARP 요청(request)에 가짜 발신자를 넣으면 막히는가 → 막음
- [x] 이더넷 발신 MAC과 ARP 본문 MAC이 다르면 → 진짜 발신자(이더넷)만 막고 죄 없는 호스트는 통신 유지
- [x] 차단 만료, 포트 기준 해제, pre_drop 해제 → 실측 통과
- [x] DHCP ACK가 컨트롤러에 와서 대응표가 만들어지는가 → 2026-12-21 실제 DHCP 교환으로 확인.
  컨트롤러 로그 `binding DHCP ACK 10.0.0.101 -> 00:00:00:00:00:01`

## 2. 동결 당일 확인

새로 clone한 폴더에서 실행합니다.

```bash
git clone https://github.com/seu030102-bit/ComputerNetwork01.git freeze-check
cd freeze-check && export PYTHONPATH=$PWD
python3 -m unittest discover -s tests
sudo python3 env/selfcheck.py
sudo ./integration_test.sh --all
sudo python3 env/rehearsal.py --set all
tar xzf datasets/w11_lab.tar.gz
```

- [x] 위 명령이 README에 적힌 설치만으로 통과 (이미 패키지가 깔린 PC가 아닌 **새 Ubuntu**에서 한 번) → 2026-12-27 확인 (`eval/results/w15/fresh_ubuntu_20261227.md`)
- [x] 최종 성능표·대응 시간표를 만든 명령과 데이터가 문서에 있음 → 보고서 8절과 부록
- [x] 저장소에 pcap, 모델 파일, 웹훅 URL, API 키가 없음 → 2026-12-27 확인
- [x] README의 기술 스택·일정이 실제와 같음 → 2026-12-27 정리

## 3. 동결 표시

전원 합의 후 팀장이 실행합니다. 태그를 올린 뒤 바뀌는 것은 PR 설명에 이유를 적습니다.

```bash
git tag -a freeze-w14 -m "14주차 코드 동결"
git push origin freeze-w14
```
