# llm/ — 경보 분석가 (Gemini API)

경보 한 건 → 설명·근거·신뢰도·대응 권고. 결과 예시는 `eval/results/w14/llm_demo.md`.

이 프로젝트의 LLM 실측은 모두 **Gemini API**(Google AI Studio 직접 호출)로 했다. 코드에는 Claude API와 Cursor SDK 경로도 남아 있지만 쓰지 않는다.

## 빠른 시작: 키만 넣으면 된다
```
echo '<키>' > ~/.gemini_key && chmod 600 ~/.gemini_key     # 또는 export GEMINI_API_KEY=<키>
LLM_PROVIDER=gemini bash llm/run.sh
```

```
echo '<키>' > ~/.gemini_key && chmod 600 ~/.gemini_key
export LLM_PROVIDER=gemini
export LLM_MODEL=gemini-3.5-flash-lite
export LLM_TIMEOUT_SEC=15
```

```
pip install cursor-sdk anthropic
export CURSOR_API_KEY=...          # 또는 ~/.cursor_key
export LLM_PROVIDER=cursor
export LLM_MODEL=composer-2.5
export LLM_TIMEOUT_SEC=60
```
`run.sh`가 가상환경·`anthropic` 설치, 단위 테스트, 샘플 경보 7건(`llm/samples.jsonl`) 분석, 결과 문서
`eval/results/w14/llm_demo.md` 갱신까지 한다. 끝나면 맨 위의 `작성: LLM n건 / 템플릿 m건`을 확인한다.
호출이 전부 실패하면(키 오류·네트워크 등) 결과 파일을 **덮어쓰지 않고** 종료코드 3과 마지막 오류 종류를 알려 준다.

## 개별 실행
```
~/.venvs/llm/bin/python llm/analyst.py --alerts llm/samples.jsonl [--no-llm] [--out result.md]
~/.venvs/llm/bin/python llm/analyst.py data/runs/<run_id> [--first] [--attack X] [--detector rule|ai] [--out result.md]
python3 -m unittest tests.test_llm_analyst        # API·네트워크 없이 통과
```
- **키**: Claude는 `ANTHROPIC_API_KEY` 또는 `~/.anthropic_key`. Gemini는 `GEMINI_API_KEY`/`GOOGLE_API_KEY` 또는 `~/.gemini_key`. Cursor는 `CURSOR_API_KEY` 또는 `~/.cursor_key`.
  키는 저장소에 두지 않고 출력하지 않는다. 채팅·커밋·로그에 붙이지 말 것.
- **제공자**: `LLM_PROVIDER=auto|anthropic|gemini|cursor`. 우리는 `gemini`로 고정해 쓴다. 기본 `auto`는 키가 있는 것을 Claude, Gemini, Cursor 순으로 고른다.
- **모델**: `LLM_MODEL`. Claude 기본 `claude-haiku-5-5`, Gemini 기본 `gemini-3.5-flash-lite`, Cursor 기본 `composer-2.5`. 모델 이름이 틀리면 호출이 실패해 템플릿으로 대체된다.
- Cursor 경로는 에이전트 호출이라 한 번에 수십 초가 걸릴 수 있다. 실시간 `--llm`은 타임아웃이면 규칙으로 대체된다.
- Gemini 무료 티어는 분당·하루 호출 한도가 있다. 실시간 실험은 `LLM_MAX_CALLS`를 넉넉히 두고, Flash-Lite를 쓴다.
- `--no-llm`: API를 부르지 않고 템플릿만. 키가 없으면 경고 한 줄과 함께 템플릿으로 대신한다.

## 동작
- **LLM이 기본**이다. 호출 오류·시간 초과·JSON 형식 불일치·**입력에 없는 MAC/IP를 지어낸 응답**은
  그 경보만 규칙 기반 템플릿으로 대체하고 `source`("llm"/"template")에 남긴다.
- **권고만 한다.** 차단을 정하지 않고 SDN과 연결되어 있지 않다(`mode: approval`).
- **보내는 정보를 줄인다.** API에는 공격 종류·탐지기·점수·공격자 MAC/IP/포트·근거 특징만 간다.
  경보 ID·요약문·시각·실험 경로·피해자 정보는 보내지 않는다(`build_prompt`, 테스트로 고정).
- **정상 인프라 보호.** 지목된 MAC이 게이트웨이·DHCP 서버면 응답이 차단을 권해도
  권고를 "차단하지 말고 오탐 확인"으로 덮어쓴다.

## 검증 상태
- 호출 경로(프롬프트·응답 검사·실패 시 대체)는 가짜 클라이언트로 시험했다.
- 가짜 키로 실제 SDK 호출까지 가 보면 인증 오류가 나고 결과 파일은 쓰이지 않는다.
- Claude·Cursor 경로는 쓰지 않기로 해 실제 응답을 재지 않았다. `eval/results/w14/llm_demo.md`는 14주차의 템플릿 예시다.
- 실시간 `--llm` 실측은 `eval/results/w15/llm_live.md`에 있다. Gemini로 ARP 스푸핑 탐지·차단·해제를 1회 확인했다. 공격 7종 실측은 `eval/results/w15/llm_gemini_20261226.md`에 있다.

## 실시간 탐지 모드 (`llm/detect.py`)

분석가 모드와 별개다. 특징 창을 보고 공격 여부와 `block`/`unblock`/`hold`를 정한다.
검사기(`llm/guard.py`)를 통과한 명령만 SDN inbox로 간다.

```
sudo PYTHONPATH=$PWD python3 capture/live.py --auto --llm --inbox data/sdn/inbox.jsonl
sudo -E ./run_demo.sh arp_spoof --llm --controller=remote --no-model
sudo -E ./run_demo.sh arp_spoof_unblock --llm --controller=remote --no-model
```

`arp_spoof_unblock`은 같은 ARP 스푸핑이지만 공격 뒤 쿨다운이 25초다. 해제 확인용이다.

- 호출 실패·형식 오류·검사 실패면 기존 규칙 탐지로 대체한다.
- 규칙이 이미 공격을 가리키는 창은 LLM이 정상이라고 해도 규칙 경보를 유지한다.
- LLM에는 ARP 충돌, 미요청 ARP 다발, DHCP·스캔·플러딩처럼 의심 창만 보낸다. 이미 차단된 대상의 창은 해제 판단을 위해 다시 본다.
- LLM 입력에 `currently_blocked`를 넣는다. 차단 중이 아닌 대상의 해제 명령은 실행하지 않는다.
- 차단된 대상의 조용한 창은 회복·해제 판단을 위해 `dns_resp` 창보다 먼저 본다.
- 공격 신호가 남은 창에서는 LLM 해제 명령을 실행하지 않는다.
- 해제는 `llm/release.py`가 한 번 더 확인한다. 창이 8초보다 오래됐거나, 막은 지 10초가 안 됐거나, 그 대상 또는 구간에 최근 10초 안에 공격 신호가 있으면 풀지 않는다. 이때는 LLM도 부르지 않는다. 시간은 `LLM_RELEASE_QUIET_SEC`로 바꾼다. 이유는 `eval/results/w15/llm_gemini_20261226.md`에 있다.
- 실시간 실험은 호출이 많으므로 `LLM_MAX_CALLS`를 넉넉히 둔다. 기본 상한은 50이다.
- `sudo`로 돌릴 때는 `-E`를 붙여 `GEMINI_API_KEY` 또는 `CURSOR_API_KEY`를 넘긴다. root로 돌리면 `/root/.gemini_key`를 읽는다.
- 분석가(`analyst.py`)는 계속 설명·권고만 한다.

## 더 할 수 있는 것 (선택)
- 실시간 연결: `capture/live.py`나 `model/live_infer.py`가 경보를 쓸 때 `analyze()`를 호출해 대시보드·디스코드
  알림(`dashboard/notify.py`)에 붙인다.
