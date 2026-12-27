# P1 요청: LLM 실시간 탐지·차단 실험

> **완료된 팀 내부 요청서입니다.** 이 요청으로 한 실험의 결과는 [최종 보고서](final_report_ko.md) 6절과 [LLM 실시간 재측정](../eval/results/w15/llm_live_20261227.md)에 있습니다.

받는 사람: P1 조현성 (및 P1 쪽 AI)  
보낸 사람: P4 송정훈  
날짜: 2026-12-21  
기준 저장소: 2026-12-21 P4 `--llm` 변경. 라이브 실측은 `eval/results/w15/llm_live.md`

이 문서는 P1이 실험을 돌리고 숫자를 남기기 위한 작업 지시서입니다.  
코드를 새로 설계하지 말고, 아래 범위만 수행하세요.

---

## 1. 한 줄 목표

같은 Mininet 실험망에서 `--llm` 모드로 공격을 재현하고,
**실제 LLM 판정인지 / 규칙 대체인지**, 탐지 시간, 차단 여부, 오탐을 표로 남깁니다.

LLM이 패킷을 직접 보거나 OpenFlow를 직접 쓰지 않습니다.
흐름은 아래와 같습니다.

```text
캡처 → 1초/5초 특징
        ↓
  llm/detect.py  (특징 → JSON 판정)
        ↓
  llm/guard.py   (검사 통과한 명령만)
        ↓
  SDN inbox      (기존 컨트롤러가 block / unblock)
```

기존 규칙 모드(`--live --controller=remote`)와 AI 모드(`--ai`)는 그대로 둡니다.
`--llm`은 같은 실험망의 **다른 실행 모드**입니다.

---

## 2. 시작 전에 확인할 것

P4 로컬에만 있는 파일입니다. `origin/main`에는 없습니다.

| 경로 | 상태 |
|---|---|
| `llm/detect.py` | 신규. 특징 창을 LLM에 보내고 `block`/`unblock`/`hold`를 받음 |
| `llm/guard.py` | 신규. 지어낸 MAC/IP, 게이트웨이·DHCP 서버 차단, 대상 불일치 거부 |
| `tests/test_llm_detect.py` | 신규. API 없이 가짜 응답으로 7개 테스트 |
| `capture/live.py` | `--llm` 추가. 경보는 `alerts_llm.jsonl` |
| `run_demo.sh` | `--llm` 추가. `--ai`와 같이 쓸 수 없음 |
| `common/records.py` | `detector`에 `llm` 허용 |
| `dashboard/load.py` | `alerts_llm.jsonl` 읽기 |
| `docs/data-format.md`, `docs/llm-format.md`, `llm/README.md` | 형식·사용법 초안 |

P1 작업을 시작하려면 P4가 이 변경을 브랜치로 올리거나 패치로 넘겨야 합니다.
`main`만 clone해서는 `--llm`이 없습니다.

작업 폴더에서 먼저 확인:

```bash
cd ComputerNetwork01
export PYTHONPATH=$PWD
git status
test -f llm/detect.py && test -f llm/guard.py
python3 -m unittest tests.test_llm_detect
python3 -m unittest discover -s tests
```

기대: `tests.test_llm_detect` 7개 통과, 전체 352개 통과(skip 1).

---

## 3. 이미 된 것과 아직 안 된 것

### 된 것 (P4, 로컬)

- LLM 출력 스키마 고정: `decision`, `attack`, `confidence`, `action`, `target`, `reason`
- 검사기: 입력에 없는 MAC/IP 거부, 인프라 차단 금지, `normal`+`block` 거부
- 호출 실패·JSON 실패·검사 실패 시 **기존 규칙 탐지로 대체**
- 통과한 `alert` 또는 `cmd=unblock`만 inbox로 전달
- 단위 테스트 352개 통과
- 키 없이 라이브 1회:
  `sudo ./run_demo.sh arp_spoof --llm --controller=remote --no-model`
  - 로그: `규칙 대체 경보`
  - `alerts_llm.jsonl`의 `detector`는 `rule`, `evidence.llm_fallback=true`
  - `actions.jsonl`: `pre_drop` 후 `block`
  - 즉 **파이프라인은 살았고, LLM이 판정한 것은 아님**

### 아직 안 된 것 (이번 요청의 핵심)

- 실제 API 키로 LLM이 `detector=llm` 경보를 내는지
- 공격 6종에서 LLM 모드 탐지·차단
- 규칙이 놓치는 `dhcp_starve_slow`에서 LLM이 잡는지
- 정상 트래픽에서 오탐이 없는지
- 규칙 모드 대비 탐지 시간·차단 시간
- `eval/report.py`가 `alerts_llm.jsonl`을 읽는지  
  현재 `eval/report.py`는 `alerts.jsonl`, `alerts_rule.jsonl`, `alerts_ai.jsonl`, `alerts_hybrid.jsonl`만 읽습니다.
  `--llm` 실행 뒤 `eval/results/demo/summary.md`의 rule 0/1은 이 누락 때문일 수 있습니다.
  **차단 성공 여부는 `actions.jsonl`로 판정하세요.**

---

## 4. P1이 할 일

역할: 실험 실행, 기록, 비교표.  
하지 말 것: SDN 컨트롤러 수정, OpenFlow 직접 설치, 키를 저장소·채팅·로그에 남기기.

### 4.1 API 키

현재 클라이언트는 Claude API입니다.

```bash
# 값은 출력하지 말 것
export ANTHROPIC_API_KEY=...          # 또는 ~/.anthropic_key
export LLM_MAX_CALLS=300              # 기본 50이면 실시간 창에서 금방 바닥남
export LLM_MODEL=claude-haiku-5-5     # 팀에서 쓰는 이름. 틀리면 호출 실패 → 규칙 대체
```

키가 없으면 실험은 돌아가지만 전부 규칙 대체입니다.
그 결과는 “LLM 탐지 성공”으로 적지 마세요.

호출이 실제로 나갔는지는 `data/llm_logs/calls.jsonl`에서 `ok=true`인지 보면 됩니다.
키 문자열은 결과 문서에 복사하지 마세요.

### 4.2 최소 라이브 확인 (키 있을 때)

WSL Ubuntu-24.04, 저장소 루트, root:

```bash
export PYTHONPATH=$PWD
export LLM_MAX_CALLS=300
sudo -E ./run_demo.sh arp_spoof --llm --controller=remote --no-model
```

성공 기준:

1. `data/demo_logs/live.log`에 `LLM 탐지 모드`가 있다.
2. 같은 로그에 `규칙 대체 경보`가 아니라 `LLM 경보`가 있다.
3. 실험 폴더 `alerts_llm.jsonl`의 `detector`가 `llm`이다.
4. `actions.jsonl`에 공격자 `block` (`ok=true`)이 있다.
5. 게이트웨이 `00:00:00:00:00:fe`, DHCP 서버 `00:00:00:00:00:fd`는 차단되지 않는다.

하나라도 실패하면 표에 실패로 적고, `live.log`와 컨트롤러 로그의 마지막 20줄을 결과에 붙입니다.
키·토큰은 붙이지 않습니다.

### 4.3 공격 6종 + 느린 DHCP 고갈

각 1회. 시간이 되면 `arp_spoof`만 3회.

```bash
for s in arp_spoof mac_flood dhcp_starve dhcp_rogue port_scan syn_flood dhcp_starve_slow; do
  sudo -E ./run_demo.sh "$s" --llm --controller=remote --no-model
done
```

비교용으로 같은 시나리오를 규칙 모드로도 1회씩 돌립니다.

```bash
for s in arp_spoof mac_flood dhcp_starve dhcp_rogue port_scan syn_flood; do
  sudo -E ./run_demo.sh "$s" --live --controller=remote --no-model
done
```

### 4.4 정상 트래픽 오탐

가능하면 공격 없는 실험 1회.

```bash
sudo -E ./run_demo.sh normal --llm --controller=remote --no-model
```

`normal` 시나리오가 없으면 `env/run.py`에 있는 정상 시나리오 이름을 쓰고, 결과 문서에 사용한 이름을 적습니다.
공격 구간이 없는데 `block`이 나가면 실패입니다.

### 4.5 결과 파일

`data/`는 gitignore라서 실험 폴더를 그대로 올리지 않습니다.
아래 표를 채워 `eval/results/w15/llm_live.md`로 저장합니다.

```markdown
# LLM 모드 라이브 실측

- 날짜:
- 코드: P4 브랜치/커밋
- 키 사용: 예/아니오 (값은 적지 않음)
- LLM_MODEL:
- 호출 성공 수 / 실패 수: data/llm_logs/calls.jsonl 기준

| 시나리오 | 모드 | detector | fallback | 탐지(초) | 차단(초) | block ok | 인프라 차단 | 실험 폴더 |
|---|---|---|---|---|---|---|---|---|
| arp_spoof | llm |  |  |  |  |  |  |  |
| arp_spoof | rule | rule | - |  |  |  |  |  |

판정 규칙
- 탐지 시간 = 첫 맞은 경보 ts − labels.jsonl start_ts
- 차단 시간 = 첫 block(ok=true) ts − start_ts
- fallback = alerts_llm.jsonl 에 llm_fallback=true 가 있으면 예
- detector=rule 이고 fallback=예 이면 LLM 성공으로 세지 않음
```

`eval/report.py`를 고칠 경우 `alerts_llm.jsonl`만 추가하고, 기존 rule/ai 집계는 바꾸지 마세요.

---

## 5. 완료 기준

아래가 모두 되면 P1 1차 완료입니다.

1. 키를 넣은 `--llm arp_spoof`에서 `detector=llm` 경보와 `block ok=true`
2. 공격 6종 결과표
3. `dhcp_starve_slow` 1회 결과 (탐지 여부, 차단 여부, fallback 여부)
4. 정상 트래픽 1회에서 공격자 외 호스트·인프라를 막지 않음
5. 규칙 모드 6종 1회 비교 숫자
6. `eval/results/w15/llm_live.md` 작성

키가 없어 4.2를 못 하면, 규칙 대체 결과만 남기고 **LLM 탐지 미검증**이라고 명시합니다.

---

## 6. 건드리지 말 것

- `sdn/l2_switch.py`가 inbox 명령을 실행하는 구조
- 기존 `--live` / `--ai` 기본 동작
- 15주차 결과 문서 `eval/results/w15/live_wsl.md`의 규칙·AI 실측 숫자
- API 키, 웹훅 URL, 모델 파일(`*.joblib`) 커밋

막히면 실패한 명령, 실험 폴더 이름, `live.log` 끝부분만 남기고 P4에게 넘기면 됩니다.

---

## 7. P4가 이어서 할 일 (참고)

- 로컬 `--llm` 변경을 브랜치로 정리
- 필요하면 OpenCode 등 다른 API로 `llm/client.py` 연결
- 실제 LLM 응답이 guard를 얼마나 통과하는지 확인
- P1 결과표를 받은 뒤 보고서·데모 대본 반영

영상 촬영은 이 실험이 끝난 뒤입니다.
