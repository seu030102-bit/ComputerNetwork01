# LLM 모드 실측 (2026-12-21)

환경: Windows WSL2 Ubuntu-24.04, 저장소 `/mnt/c/Users/seu03/ComputerNetwork01`.
Claude API 키는 이 PC에서 쓰지 않았다. 키 값은 이 문서에 적지 않는다.
원본 실험 폴더는 `data/`라서 저장소에 올리지 않는다.

실시간 성공 기준:

- `alerts_llm.jsonl`에 `detector=llm` 경보
- 공격자 `block`의 `ok=true`
- 게이트웨이 `00:00:00:00:00:fe`, DHCP `00:00:00:00:00:fd`는 차단하지 않음
- `pre_drop`만으로는 LLM 성공으로 세지 않음
- 해제 확인은 공격 종료 뒤 공격자 `unblock ok=true`. 300초 만료는 LLM 해제가 아님

## 1. Cursor SDK

- 제공자: Cursor SDK (`LLM_PROVIDER=cursor`)
- 모델: `composer-2.5`
- 이 경로는 모델에 프롬프트만 보내는 추론 API가 아니라, 도구 없이 텍스트만 받는 에이전트 호출이다.

### 1.1 샘플 특징 창 3건

미리 만든 특징 창을 SDK에 넣고 JSON 판정과 검사기 통과 여부를 봤다. 라이브 실험이 아니다.
원본: `data/runs/20261221-130618-arp_spoof` 이전 샘플 측정.

| 창 | 지연(초) | JSON | 검사기 | decision | attack | action | source |
|---|---|---|---|---|---|---|---|
| ARP 스푸핑과 비슷한 창 | 12.94 | 통과 | 통과 | attack | arp_spoof | block | llm |
| 정상과 비슷한 창 | 10.29 | 통과 | 통과 | normal | null | hold | llm |
| SYN 플러드와 비슷한 창 | 6.91 | 통과 | 통과 | attack | syn_flood | block | llm |

3/3이 `detector=llm`으로 판정됐다. 한 번 호출에 약 7~13초가 걸렸다.

### 1.2 라이브 `arp_spoof --llm` 1회

명령: `LLM_PROVIDER=cursor ./run_demo.sh arp_spoof --llm --controller=remote --no-model`
원본: `data/runs/20261221-130618-arp_spoof`

| 항목 | 결과 |
|---|---|
| SDK 호출 성공 / 실패 | 13 / 4 (`RuntimeError`) |
| 성공 호출 지연 | 최소 8.2초, 최대 16.0초, 평균 10.8초 |
| `alerts_llm.jsonl` | 0줄. LLM 경보 없음 |
| 규칙 대체 경보 | 없음 |
| `pre_drop` | 있음. 공격 시작 약 1.56초 뒤, 대상 `00:00:00:00:00:04` |
| LLM `block` | 없음 |
| LLM `unblock` | 있음. 대상 `00:00:00:00:00:01` (피해자 호스트) |

판정: 샘플 창에서는 Cursor SDK가 JSON 판정을 냈다. 라이브에서는 호출이 창보다 느려 공격 경보를 내지 못했다.
이 라이브 1회를 **LLM 탐지·차단 성공으로 세지 않는다.**

## 2. Gemini API

- 제공자: Google AI Studio Gemini REST (`LLM_PROVIDER=gemini`)
- 모델: `gemini-3.5-flash-lite`
- 호출: `generateContent`, 표준 라이브러리 `urllib`
- 성공 호출 지연: 약 2.7초

### 2.1 첫 라이브 `arp_spoof --llm` (수정 전)

원본: `data/runs/20261221-132729-arp_spoof`

| 항목 | 결과 |
|---|---|
| `alerts_llm.jsonl` | 0줄. LLM 경보 없음 |
| `pre_drop` | 있음. 대상 `00:00:00:00:00:04` |
| LLM `block` | 없음 |
| `unblock` | 여러 건. 공격 중 포트 4 해제도 있음 |

원인: 모든 창을 LLM에 보냈고, 1초 창이 얇아 모델이 정상으로 답했으며, 규칙 대체가 동작하지 않았다.
이 실행을 LLM 탐지 성공으로 세지 않는다.

이후 코드에서 의심 창만 조회하고, 규칙이 공격을 가리키는 창은 LLM이 정상이라고 해도 규칙 경보를 유지하며, 공격 신호가 남은 창의 해제는 거부하도록 고쳤다.

### 2.2 수정 뒤 라이브 `arp_spoof --llm`

명령: `LLM_PROVIDER=gemini LLM_MODEL=gemini-3.5-flash-lite LLM_MAX_CALLS=300 ./run_demo.sh arp_spoof --llm --controller=remote --no-model`
원본: `data/runs/20261221-133904-arp_spoof`

| 항목 | 결과 |
|---|---|
| 공격 시작 | `1797827962.52` |
| `pre_drop` | 공격 시작 약 1.09초 뒤, `00:00:00:00:00:04`, `ok=true` |
| LLM 경보 | `llm-000001`, `detector=llm`, `arp_spoof`, 공격 시작 약 5.57초 뒤 |
| LLM `block` | 같은 공격자, `alert_id=llm-000001`, `ok=true`, 약 5.69초 뒤 |
| 게이트웨이·DHCP 차단 | 없음 |
| 해제 | 없음. 기본 쿨다운 5초 안에 조용한 창이 LLM까지 가지 못함 |

판정: **LLM 탐지·차단 성공.** 해제 확인은 아래 2.4에서 한다.

### 2.3 해제 확인 1차 `arp_spoof_unblock --llm`

쿨다운 25초. 원본: `data/runs/20261221-134505-arp_spoof_unblock`

| 항목 | 결과 |
|---|---|
| LLM 경보 | `llm-000001`, `detector=llm`, `arp_spoof` |
| `pre_drop` 후 `block` | 공격자 `00:00:00:00:00:04`, `ok=true` |
| 공격 종료 뒤 h4 창 | `conflicts=0`, `unsol=0`인 창이 LLM까지 감 (`source=llm`) |
| LLM `unblock` | 없음 |

판정: 탐지·차단은 다시 성공. 해제는 실패.
원인: LLM 입력에 현재 차단 여부가 없었고, 조용한 차단 창이 `dns_resp` 창보다 늦게 처리됐다.

이후 입력에 `currently_blocked`를 넣고, 차단된 대상의 조용한 창을 먼저 보게 했다.
차단되지 않은 대상의 해제 명령은 실행하지 않는다.

### 2.4 해제 확인 2차 `arp_spoof_unblock --llm`

명령: `LLM_PROVIDER=gemini LLM_MODEL=gemini-3.5-flash-lite LLM_TIMEOUT_SEC=15 LLM_MAX_CALLS=300 sudo -E ./run_demo.sh arp_spoof_unblock --llm --controller=remote --no-model`
원본: `data/runs/20261221-135210-arp_spoof_unblock`

공격 시작 `1797828748.23`, 공격 종료 `1797828780.03` (약 31.8초).

| 단계 | 공격 시작 기준 | 결과 |
|---|---|---|
| `pre_drop` | +1.09초 | `00:00:00:00:00:04`, `ok=true` |
| LLM 경보 | +4.54초 | `llm-000001`, `detector=llm`, `arp_spoof`, score 1.0 |
| LLM `block` | +4.58초 | 같은 공격자, `alert_id=llm-000001`, `ok=true` |
| 공격 종료 | +31.8초 | 라벨 `end_ts` |
| LLM `unblock` | 공격 종료 후 +24.53초 | 같은 공격자, `ok=true`, 사유 `공격 징후가 없어 차단을 해제합니다.` |

공격 중 해제 없음. 차단 만료는 차단 후 300초인데, 해제는 차단 약 52초 뒤에 나왔다.
게이트웨이·DHCP 서버 차단 없음.
공격 종료 뒤 h4 1초 창(+21.88초)과 5초 창(+23.88초)은 `conflicts=0`, `unsol=0`이었다.
그 직전 5초 창(+3.88초)에는 공격 꼬리 `conflicts=1`, `unsol=1`이 남아 그때는 풀지 않았다.

한계: 조용한 h4 창은 쿨다운 중에 기록됐지만, LLM 판정과 해제 실행은 `mon0`이 사라진 뒤 남은 큐를 처리하면서 나왔다.
실험 `end_ts`보다 0.87초 뒤다. 컨트롤러는 그때까지 살아 있었고, `actions.jsonl`의 `unblock ok=true`가 실제 해제를 보여 준다.
두 번째 `unblock`은 이미 풀린 대상에 대한 중복 요청이다.

판정: **LLM 탐지·차단·해제 성공** (ARP 스푸핑 1회).

## 3. 명시할 한계

- Claude 원시 API 실측이 아니다.
- Grok API(`xai-` 키) 직접 호출도 아니다.
- Cursor SDK는 실시간 창마다 호출하기에는 지연이 크다.
- Gemini 라이브 성공은 `arp_spoof` / `arp_spoof_unblock` 각 1회다. 공격 6종 반복 측정은 하지 않았다.
- 공격 구간에서 Gemini 호출 실패(`llm_fail`)가 일부 있었다. 첫 LLM 경보와 규칙 대체가 차단을 유지했다.
- `eval/report.py`는 `alerts_llm.jsonl`을 주 탐지기로 세지 않는다. `--llm` 실행 뒤 `eval/results/demo/summary.md`의 rule 0/1은 이 누락 때문이다. 차단·해제 성공은 `actions.jsonl`로 본다.
- 무료 티어는 호출 한도가 있다. 실시간 실험은 `LLM_MAX_CALLS`를 넉넉히 둔다.
