# llm/ — 경보 분석가 (Claude API)

경보 한 건 → 설명·근거·신뢰도·대응 권고. 결과 예시는 `eval/results/w14/llm_demo.md`.

## 빠른 시작: 키만 넣으면 된다
```
echo '<키>' > ~/.anthropic_key && chmod 600 ~/.anthropic_key     # 또는 export ANTHROPIC_API_KEY=<키>
bash llm/run.sh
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
- **키**: 환경 변수 `ANTHROPIC_API_KEY`, 없으면 키 파일(`ANTHROPIC_API_KEY_FILE`, 기본 `~/.anthropic_key`).
  키는 저장소에 두지 않고 출력하지 않는다. 채팅·커밋·로그에 붙이지 말 것.
- **모델**: `LLM_MODEL` (기본 `claude-haiku-5-5`). 모델 이름이 틀리면 호출이 실패해 템플릿으로 대체된다.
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
- 호출 경로(프롬프트·응답 검사·실패 시 대체)는 가짜 클라이언트로 시험했다(테스트 31개).
- 가짜 키로 실제 SDK 호출까지 가 보면 인증 오류(`AuthenticationError`)가 나고 결과 파일은 쓰이지 않는다 → 호출 형식은 SDK가 받아들임.
- **아직 안 한 것(키 필요)**: 모델 이름 유효성, 7건 실제 응답, 지어낸 사실 여부, JSON 안정성, 응답 시간. `bash llm/run.sh` 후 이 절을 갱신한다.

## 실시간 탐지 모드 (`llm/detect.py`)

분석가 모드와 별개다. 특징 창을 보고 공격 여부와 `block`/`unblock`/`hold`를 정한다.
검사기(`llm/guard.py`)를 통과한 명령만 SDN inbox로 간다.

```
sudo PYTHONPATH=$PWD python3 capture/live.py --auto --llm --inbox data/sdn/inbox.jsonl
sudo ./run_demo.sh arp_spoof --llm --controller=remote --no-model
```

- 호출 실패·형식 오류·검사 실패면 기존 규칙 탐지로 대체한다.
- 실시간 실험은 호출이 많으므로 `LLM_MAX_CALLS`를 넉넉히 둔다. 기본 상한은 50이다.
- 분석가(`analyst.py`)는 계속 설명·권고만 한다.

## 더 할 수 있는 것 (선택)
- 실시간 연결: `capture/live.py`나 `model/live_infer.py`가 경보를 쓸 때 `analyze()`를 호출해 대시보드·디스코드
  알림(`dashboard/notify.py`)에 붙인다.
