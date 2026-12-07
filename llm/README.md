# llm/ — 경보 분석가 (시연용 C안, B로 확장 가능)

경보 한 건 → 설명·근거·신뢰도·대응 권고. 결과 예시는 `eval/results/w14/llm_demo.md`.

```
python3 llm/analyst.py data/runs/<run_id> [--first] [--attack X] [--detector rule|ai] [--out result.md]
python3 -m unittest tests.test_llm_analyst        # API·네트워크 없이 통과
```

## 지금(C안)
- 기본은 **템플릿**이다. API를 부르지 않는다. 키도 필요 없다.
- `--llm`을 줘도 `ANTHROPIC_API_KEY`나 `anthropic` 패키지가 없으면 템플릿으로 대신한다(경고 한 줄).
- 환경에 키가 없어 **실제 LLM 호출은 한 번도 해 보지 못했다.** 호출 경로(프롬프트·응답 검사·실패 시 대체)는
  가짜 클라이언트로만 시험했다.

## 안전장치 (C·B 공통)
- **권고만 한다.** 차단을 정하지 않고 SDN과 연결되어 있지 않다(`mode: approval`).
- **실패하면 템플릿.** 호출 오류·시간 초과·JSON 형식 불일치·값 범위 밖은 모두 템플릿으로 대체하고 `source`에 남긴다.
- **보내는 정보를 줄인다.** API에는 공격 종류·탐지기·점수·공격자 MAC/IP/포트·근거 특징만 간다.
  경보 ID, 요약문, 시각, 실험 경로, 피해자 정보는 보내지 않는다(`build_prompt`, 테스트로 고정).
- **정상 인프라 보호.** 지목된 MAC이 게이트웨이·DHCP 서버면 LLM이 차단을 권해도
  권고를 "차단하지 말고 오탐 확인"으로 덮어쓴다.

## B로 넓히려면 (실제 LLM 사용)
코드는 이미 `analyze(alert, client)` 구조라 아래만 하면 된다.

1. **팀 동의**: 경보 내용(위 "보내는 정보")이 외부 API로 나간다. 실험망 데이터라 개인정보는 없지만 동의를 받는다.
2. 키 발급·보관: `export ANTHROPIC_API_KEY=...` (**저장소에 올리지 않는다**).
3. `pip install anthropic`, 실행은 `python3 llm/analyst.py <실험> --llm`. 모델은 `LLM_MODEL`(기본 `claude-haiku-5-5`).
4. **실제 응답 검증(아직 안 함)**: 6종 + AI 오탐 경보에 돌려 보고, 입력에 없는 사실을 지어내지 않는지,
   JSON 형식이 안정적인지, 응답 시간이 시연에 쓸 만한지 확인한다. 이 결과로 프롬프트(`_SYSTEM`)를 다듬는다.
5. (선택) 실시간 연결: `capture/live.py`나 `model/live_infer.py`가 경보를 쓸 때 `analyze()`를 호출해 대시보드·디스코드
   알림(`dashboard/notify.py`)에 붙인다. 이때도 차단 결정은 연결하지 않는다.
6. (선택) 자동 모드: 사람 승인 없이 차단까지 이어 붙이는 것은 하지 않는다. 필요하면 별도 논의.
