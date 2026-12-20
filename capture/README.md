# capture/ — 패킷 캡처와 특징 추출 (P2)

캡처(`capture.pcap`)에서 탐지기가 쓸 특징(`feat_host`, `feat_seg`)을 뽑습니다.
형식은 [`../docs/data-format.md`](../docs/data-format.md) 2.2, 2.3.

## 사용

```bash
# 저장소 루트에서 (WSL)
python3 capture/extract.py data/runs/<run_id>
# → features_1s.jsonl, features_5s.jsonl 생성
python3 common/records.py check data/runs/<run_id>
```

## 15주차: LLM 입력용 경보 컨텍스트 (`llm_context.py`)

경보 한 건 + 그 실험의 특징 → LLM에 보낼 작은 JSON. `llm/analyst.py` `build_prompt()`와 같은 필드에
`context`(경보 앞뒤 창 `series`, 평소 수준 `baseline`, LAN 요약 `lan`, 근처 경보 `related`, 이미 차단 `blocked`)를 붙인다.
형식·제한은 [docs/llm-format.md §5](../docs/llm-format.md).

```bash
python3 -m capture.llm_context data/runs/<run_id> [--alert-id rule-000001 | --all] [--max-chars 1500]
python3 -m capture.llm_context data/runs/* --stats          # 크기 통계
python3 llm/analyst.py data/runs/<run_id> --context          # 분석가에 붙여 보내기 (P5)
```

- **용량**: 기본 1500자(약 500 토큰) 상한. 넘으면 related → baseline → lan → 먼 창 순서로 줄이고 `context.trimmed`에 남김.
  w13 실험 146개의 경보 408건: 평균 675자, 최대 1022자, 줄인 경보 0건.
- **개인정보**: 절대 시각·경보 ID·요약·피해자·`extra`·패킷 내용 없음. 공격자 MAC/IP만 그대로, 나머지 MAC/IP는
  `gateway`·`dhcp_server`·`client-N`·`other-N`으로 바꿈. pcap은 보내지 않음.

## 14주차: 공개용 캡처 정리 · ☆ 경보 앞뒤 패킷 pcap

| 파일 | 하는 일 |
|---|---|
| `publish.py` | 개인정보를 뺀 공개용 데이터셋 (`data/public/lab-v1/`, `--tar`면 압축본 + SHA256SUMS) |
| `clip.py` | 경보마다 앞뒤 패킷을 `alert_pcaps/<alert_id>.pcap`으로 (오프라인). 실시간은 `live.py --clip` |
| `pcapio.py` | 표준 라이브러리만 쓰는 pcap 읽기/쓰기 (scapy보다 수십 배 빠름) |

### 공개용 캡처 (`publish.py`)

```bash
python3 capture/publish.py --all --tar      # → data/public/lab-v1/, data/public/lab-v1.tar.gz
```

원본 pcap을 훑어 보니 실험망이라도 **공개하면 안 되는 내용**이 있었습니다:
gw 웹서버가 저장소 폴더를 서빙해서 HTTP 응답 1,674개에 **실험 PC의 폴더 목록**이 들어 있었고,
서버·클라이언트 프로그램 버전, iperf 제어 JSON도 있었습니다.

| 정리 | 방법 |
|---|---|
| TCP/UDP 페이로드 | **같은 길이의 0**으로 → 패킷 수·바이트 수 특징이 원본과 같음 |
| DNS·DHCP | 특징 계산에 필요해서 남김 (DNS 이름은 실험용 `*.lab.test`뿐). DHCP 호스트 이름류 옵션(12, 15, 60, 81)은 가림 |
| 실험망 밖 IPv4 주소 | 192.0.2.0/24로 일관되게 바꿈 (지금 데이터엔 없음) |
| 체크섬 | IP·TCP·UDP·ICMP 다시 계산. 원본은 veth 체크섬 오프로드로 TCP/UDP 체크섬이 많이 틀려 있었는데 공개본은 전부 맞음 |
| 텍스트 파일 | 홈 경로·사용자 이름·PC 이름 가림 |

검증 결과 (2026-12-01, w11_lab 21개 실험, `datasets/public_audit.md`):

- 공개본 pcap으로 특징을 다시 뽑으면 **21개 실험 모두 원본 특징과 완전히 같음**
- 원본에 있던 문자열(폴더 목록, `SimpleHTTP`, `Wget`, `Host:`, iperf `client_version` …) 공개본에서 **0건**
- 압축본 6.0MB (원본 pcap 421MB) → `datasets/lab-v1_public.tar.gz`

### ☆ 경보 앞뒤 패킷 pcap

```bash
# 실시간: 경보가 나면 근거 창 시작 5초 전 ~ 경보 5초 뒤 패킷을 저장
sudo PYTHONPATH=$PWD python3 capture/live.py --auto --rules --clip [--pre 5 --post 5]
# 오프라인: 끝난 실험의 경보(alerts*.jsonl 전부)
python3 capture/clip.py data/runs/<run_id>
```

→ `<실험 폴더>/alert_pcaps/<alert_id>.pcap` + 목록 `alert_pcaps/index.jsonl` (data-format 2.6).
**P5**: 대시보드에서 경보 옆에 `index.jsonl`의 `file`로 내려받기 링크를 달면 됩니다. Wireshark로 바로 열림.

실시간은 최근 약 17초치 패킷을 메모리(최대 256MB)에 들고 있다가 경보 뒤 5초가 지나면 파일로 씁니다.
검증: arp_spoof·mac_flood·syn_flood 실험에서 경보마다 pcap 생성(810~1,380패킷, 11~15초), 공격 패킷 포함 확인.

## 13주차: 특징 정리 · 캡처 처리 속도 · 차단된 대상 경보 억제

| 파일 | 하는 일 |
|---|---|
| [`FEATURES.md`](FEATURES.md) | **특징 사전** + 특징별 정상/공격 분리도 표 + 정리 결과 |
| `feature_stats.py` | 데이터셋 CSV → FEATURES.md 분리도 표 다시 만들기 |
| `fastparse.py` | scapy 대신 필요한 헤더만 직접 읽는 파서 (scapy와 같은 판단) |
| `bench.py` | 처리 속도 측정 (`offline`: 단계별 pps, `live`: veth + tcpreplay로 속도 올려가며 누락 측정) |
| `blocked.py` | SDN actions.jsonl을 따라 읽어 이미 막힌 대상 추적 (`live.py --actions`) |

### 특징 정리 (자세히는 [FEATURES.md](FEATURES.md))

- **버그 수정**: DHCP ACK의 IP를 ACK를 **보낸 서버 MAC**에 묶고 있었음 → 클라이언트 MAC(`chaddr`)으로,
  정상 DHCP 서버의 ACK만 믿도록 (P4 `sdn/binding.py`와 같은 규칙). 지금 데이터엔 ACK가 0건이라 기존 특징은 그대로(재추출 바이트 동일).
- 공격마다 분리도 1.00에 가까운 특징이 최소 하나 있음 → 규칙 R1~R7이 고른 특징과 일치.
- mac_flood는 feat_host로는 안 잡힘(가짜 MAC이 흩어짐) → feat_seg 전용. `arp_grat`, `dhcp_ack`는 지금 데이터에서 항상 0.
- dhcp_starve 동안 **정상 DHCP 서버가 OFFER를 초당 540개**까지 보냄(정상 라벨) → `dhcp_offer`만 보면 오판, "정상 서버 아님" 조건 필요.

### 캡처 처리 속도 (`bench.py`, 2026-12-01 WSL)

scapy로 패킷을 해석하던 12주차 방식은 **초당 2,800~3,700개**가 한계였고, 실험망 최대
**4,184 pps**(port_scan 순간)보다 느렸습니다(커널 버퍼 64MB가 버텨 줬을 뿐). 해석을 `fastparse.py`로 바꿈:

| 처리 (오프라인, 패킷 5만 개) | normal | mac_flood |
|---|---|---|
| scapy 해석만 (예전 방식 상한) | 5,401 pps | 5,957 pps |
| **새 파서 + 특징 계산** | **73,259 pps (×14)** | **65,002 pps (×11)** |

실시간 경로 전체(원시 소켓 → 파서 → 특징 → 규칙 판정), veth에 tcpreplay로 6초씩:

| 보낸 속도 | normal 표본 | mac_flood 표본 | `--clip` 켬 (normal / mac_flood) |
|---|---|---|---|
| 10,000 pps | ✅ 누락 0 | ✅ | ✅ / ✅ |
| 20,000 pps | ✅ | ✅ | ✅ / ✅ |
| 40,000 pps | ✅ | ❌ 지연 버림 27% | ❌ / ❌ |
| 60,000 pps | ❌ 지연 버림 0.7% | ❌ | – |

→ **실험망 최대의 5~10배 여유.** 특징 기록 지연은 속도와 상관없이 중앙값 310~370ms(창 끝 후 기다림 0.3초 포함).

- 21개 실험을 새 파서로 다시 추출 → 특징 파일 42개 **바이트 단위로 동일**, 전체 재추출 7.7초(예전엔 수 분).
- 실시간 ↔ 오프라인 일치 재확인(arp_spoof): ARP 충돌 1초 창 29/29, 5초 창 7/7, 잘못된 경보 0, 탐지 1.54초.
- `live.py`는 scapy 스니퍼 대신 AF_PACKET 원시 소켓 + 커널 수신 시각(SO_TIMESTAMPNS)을 씀 → 처리가 밀려도 패킷이 맞는 창에 들어감.

```bash
python3 capture/bench.py offline
sudo PYTHONPATH=$PWD python3 capture/bench.py live [--rates 5000,20000,40000] [--clip]
```

### 이미 차단된 대상 경보 억제 (P4 제안)

```bash
sudo PYTHONPATH=$PWD python3 capture/live.py --auto --rules --inbox data/sdn/inbox.jsonl
#   --inbox를 주면 같은 폴더의 actions.jsonl을 자동으로 따라 읽음 (--actions로 직접 지정, --no-suppress로 끔)
```

| action | 억제하는 경보 | 언제까지 |
|---|---|---|
| block (MAC) | 그 MAC의 모든 공격 | `expires_ts` (null이면 unblock까지) |
| block (포트만) | 그 포트의 모든 공격 | 〃 |
| pre_drop | 그 MAC의 **arp_spoof만** (ARP만 버리므로) | `expires_ts`, null이면 + `SDN_BLOCK_TIMEOUT`(300초) |
| unblock | 억제 해제 | – |

- 같은 (공격자, 공격)으로 이미 경보를 냈으면 → 억제하고 `alerts_suppressed.jsonl`에만 남김.
- **탐지보다 차단이 먼저**(사전 차단)였으면 → 첫 경보 1개는 `alerts_rule.jsonl`에 기록(`evidence.already_blocked`), SDN으로는 안 보냄.
  다 억제하면 대시보드에 공격이 안 보이고 P5 평가에서 탐지 실패로 세기 때문.

검증 (P4 `p4/pre-block` 컨트롤러 + 실험, 2026-12-01):

| 시나리오 | 차단 | 경보 | 억제 |
|---|---|---|---|
| arp_spoof | pre_drop +0.52~0.78초 | +1.54초 1개 (`already_blocked`, inbox 0줄) | 3개 |
| syn_flood | block +4.08초 (경보 +3.95초 → 130ms 뒤) | 1개 | 2개 |
| mac_flood | 없음 (경보 공격자 포트가 null → P4가 막을 대상이 없음) | 2개 | 0 |

## 12주차: 실시간 스트리밍 캡처 → 탐지기 전달

| 파일 | 하는 일 |
|---|---|
| `features.py` | 특징 계산(`FeatureAggregator`). **오프라인 `extract.py`와 실시간 `live.py`가 같은 코드**를 씀 |
| `live.py` | 실험 중 `mon0`에서 바로 캡처 → 창이 끝날 때마다 `features_{1s,5s}.jsonl`에 한 줄씩 추가. `--rules`면 P4 규칙으로 즉시 판정 |
| `follow.py` | 특징·경보 파일을 `tail -f`처럼 읽는 공용 도구 (P3 AI 등 다른 탐지기용) |

### 실행 (터미널 2~3개, 프로젝트 루트)

```bash
# (선택) SDN 차단까지: 터미널 0 — sdn/README.md 라이브 절차
mkdir -p data/sdn && : > data/sdn/inbox.jsonl && : > data/sdn/actions.jsonl
SDN_INBOX=$PWD/data/sdn/inbox.jsonl SDN_ACTIONS=$PWD/data/sdn/actions.jsonl \
  PYTHONPATH=$PWD osken-manager sdn.l2_switch

# 터미널 1 — 실시간 캡처 + 규칙 탐지 (실험보다 먼저 띄움)
sudo PYTHONPATH=$PWD python3 capture/live.py --auto --rules --inbox data/sdn/inbox.jsonl
#   SDN 없이 경보만 보려면 --inbox 빼기

# 터미널 2 — 실험 (SDN을 쓰면 --controller remote)
sudo python3 env/run.py arp_spoof --controller remote
```

- `--auto`: `mon0`이 생기면 그 뒤에 생긴 가장 새 실험 폴더에 붙고, `mon0`이 사라지면(실험 끝) 남은 창을 내보내고 끝남.
- 경보는 `<실험 폴더>/alerts_rule.jsonl`에 바로 추가되므로 **대시보드(P5)가 실시간으로 표시**합니다.
- 실시간 경보의 `ts`는 판정을 마친 시각, `feature_ts`는 근거가 된 창이 끝난 시각입니다(data-format 2.4).
- 특징 기록의 `extra.lag_ms` = 창이 끝난 뒤 파일에 쓰이기까지 걸린 시간.
- 실험이 끝난 뒤 `extract.py`를 돌리면 pcap 기준으로 특징을 다시 만듭니다(덮어씀). 오프라인 평가는 이 값을 씁니다.

### 다른 탐지기에서 실시간 특징 받기 (P3)

```python
from capture.follow import follow_many
for rec in follow_many([run_dir / "features_1s.jsonl", run_dir / "features_5s.jsonl"],
                       idle_timeout=30):
    if rec["type"] == "feat_host":
        ...   # 모델에 넣고, 공격이면 alerts_ai.jsonl 에 write
```

파일이 아직 없거나, 마지막 줄이 덜 쓰였거나, 파일이 비워져도 알아서 처리합니다.

### 검증 결과 (2026-11-28, WSL Ubuntu 24.04)

| 항목 | 결과 |
|---|---|
| 오프라인 결과 그대로인지 | 11주차 21개 실험을 새 `extract.py`로 다시 추출 → 특징 파일 42개 **바이트 단위로 동일** |
| 실시간 탐지 (공격 시작 → 경보) | arp_spoof 1.0~1.9초, mac_flood 1.9초, syn_flood 2.1초, dhcp_starve 1.9초. 잘못된 경보 0 |
| 실시간 차단 (공격 시작 → SDN drop 설치) | arp_spoof **2.06초** (`in_port=4, dl_src=…:04 → drop`) |
| 캡처 누락 | 수신 버퍼 64MB로 커널 drop 0, 늦은 패킷 0. 실시간 패킷 수 ≈ 오프라인(6,327 vs 6,305) |
| 특징 기록 지연 | 창 끝 후 중앙값 약 350ms (기다림 0.3초 포함), 최대 400ms |

참고: 미러 포트는 스위치가 drop하기 **전** 패킷을 복사하므로, 차단 뒤에도 공격자 패킷이 캡처되고
같은 경보가 10초마다 다시 납니다. → 13주차에 `--actions`로 해결(아래).

## 11주차: 데이터 수집·라벨링

| 파일 | 하는 일 | root |
|---|---|---|
| `collect.py` | 공격 시나리오 반복 실행 + 정상 전용 실험 → 실험마다 `extract.py` → 끝나면 `verify.py`, `label.py` 자동 실행 | 필요 |
| `verify.py` | **라벨 검증**: labels.jsonl이 실제 캡처 흔적과 맞는지 + 수집량 체크리스트 | 불필요 |
| `label.py` | 특징 창마다 정답을 붙인 CSV 데이터셋 (P3 학습, P4 임계치용) | 불필요 |

```bash
export PYTHONPATH=$PWD
python3 capture/collect.py --dry-run          # 실행 계획·예상 시간만 확인
sudo python3 capture/collect.py               # 공격 6종 × 3회 + 정상 30분(10분 × 3), 약 1시간
sudo python3 capture/collect.py --repeat 5 --with-evasive   # 반복 5회, *_slow 회피 공격 포함

# 수집 뒤 따로 다시 돌릴 때 (sudo 불필요)
python3 capture/verify.py --all               # → data/dataset/verify.md
python3 capture/label.py --all                # → data/dataset/{host,seg}_{1s,5s}.csv
```

- 공격 실험은 `env/run.py`(P1)를 그대로 부릅니다. P1의 11주차 공격(`dhcp_starve`, `dhcp_rogue`,
  `port_scan`, `syn_flood`)이 `scenarios.py`에 없으면 건너뛰고 알려 줍니다.
- 정상 실험(`<시각>-normal`)은 run.py의 망 구성·캡처 함수를 재사용하고 공격만 뺍니다.
  `labels.jsonl`은 빈 파일(= 전부 normal)입니다.
- 회차별로 섞어 실행하므로(1회차 6종 → 2회차 6종 …) 중간에 멈춰도 공격 종류가 고르게 남습니다.
- 진행 기록은 `data/collect_log.jsonl`. sudo로 만든 파일은 끝날 때 원래 사용자 소유로 돌려놓습니다.

### 라벨 규칙 (`label.py`)

창 `[ts − win, ts]`와 공격 구간이 겹친 비율(`overlap`)이 **0.5 이상**이면 그 공격, 아니면 `normal`.
`0 < overlap < 0.5`인 경계 창은 `ambiguous=1`로 표시합니다(학습에서 빼거나 따로 다룸).

| 행 | 공격 행이 되는 조건 |
|---|---|
| `host_*.csv` (feat_host) | 출발지 MAC = 공격자 MAC, 또는 meta에 없는 MAC(가짜 MAC)이고 공격이 `mac_flood`·`dhcp_starve` |
| `seg_*.csv` (feat_seg) | 포트 = 공격자 포트, 또는 포트 null(가짜 MAC 구간)이고 공격이 `mac_flood`·`dhcp_starve` |

열: `run_id, scenario, rep(반복 회차), ts, win, …특징…, label, overlap, ambiguous, evasive, attack_id`.
**학습/테스트는 `run_id`(또는 `rep`)로 나누세요.** 같은 실험의 창이 양쪽에 들어가면 점수가 부풀려집니다.

### 라벨 검증 기준 (`verify.py`)

| 결과 | 조건 |
|---|---|
| 실패 → 다시 수집 | label 없음/형식 오류/attack_id 중복, 공격 종류 ≠ 시나리오, 공격자 MAC이 meta의 attacker가 아님, 공격 구간이 실험 밖, **공격 구간에 흔적이 전혀 없음** |
| 경고 → 확인 | 흔적 약함(임계치 미만), 흔적이 start_ts보다 3초 넘게 늦음, end_ts보다 3초 넘게 일찍 끝남, 라벨 구간 밖에도 같은 흔적, 정상 구간에 ARP 충돌·가짜 MAC·등록 안 된 DHCP OFFER |

공격별 "흔적"은 1초 특징에서 셉니다: ARP 스푸핑 = 공격자 `arp_rep`, MAC 플러딩 = null 구간 `new_src_macs`,
DHCP 고갈 = null 구간 `dhcp_discover`, 가짜 DHCP = 공격자 `dhcp_offer+ack`, 스캔·SYN flood = 공격자 `tcp_syn`.
마지막에 11주차 체크리스트(공격별 반복, 라벨 검증, 정상 30분)를 ✅/❌로 출력합니다.

## 무엇을 계산하나

- **ARP 충돌(`arp_ip_conflicts`)**: 캡처를 시각 순서로 훑으며 IP-MAC 대응표를 **학습**하고
  (처음 본 쌍 등록, DHCP ACK로 갱신), 그 표와 다른 MAC이 같은 IP를 주장하면 충돌로 셈.
- **미요청 ARP 응답(`arp_rep_unsolicited`)**: 최근 5초 내 who-has 요청이 없던 ARP 응답.
- **구간별 새 MAC(`feat_seg.new_src_macs`)**: MAC 플러딩 신호.
- 그 외 패킷/바이트 수, DHCP·TCP·DNS 카운트 등(11주차 규칙용, 없으면 0).

## 검증 상태 (2026-11-13, 실제 pcap)

- ✅ arp_spoof/mac_flood 캡처에서 features 생성 → 형식 검사 통과
- ✅ ARP 스푸핑 캡처에서 공격자(`…04`)의 `arp_ip_conflicts=1` 정확히 계산
- ✅ MAC 플러딩 캡처에서 1초당 새 MAC 19~27개 계산

## 한계 (의도된 것)

- **오프라인 pcap은 '들어온 스위치 포트'를 담지 않음.** 미러 캡처에는 입력 포트 정보가 없어서,
  포트는 `meta.json`의 MAC→포트로 역산함. meta에 없는 MAC(플러딩용 가짜 MAC)은 포트 `null`
  구간으로 묶음(data-format 2.3의 null 허용). **포트별 정확 집계는 실시간 캡처(12주차)**에서.
- **대응표 학습은 "정상 통신이 먼저"임을 가정.** 시나리오의 워밍업 구간에서 진짜 IP-MAC이
  먼저 학습되므로 이후 사칭이 충돌로 잡힘. 워밍업 없이 공격이 가장 먼저 오면 오학습 가능.
