# llm/ — 경보 분석가 (Claude API)

경보 한 건 → 설명·근거·신뢰도·대응 권고. 결과 예시는 `eval/results/w14/llm_demo.md`.

## 실행
```
python3 -m venv ~/.venvs/llm && ~/.venvs/llm/bin/pip install anthropic     # 한 번만
~/.venvs/llm/bin/python llm/analyst.py data/runs/<run_id> [--first] [--attack X] [--detector rule|ai] [--out result.md]
python3 -m unittest tests.test_llm_analyst        # API·네트워크 없이 통과
```
- **키**: 환경 변수 `ANTHROPIC_API_KEY`, 없으면 키 파일(`ANTHROPIC_API_KEY_FILE`, 기본 `~/.anthropic_key`).
  키는 저장소에 두지 않고 출력하지 않는다. 채팅·커밋·로그에 붙이지 말 것.
- **모델**: `LLM_MODEL` (기본 `claude-haiku-5-5`).
- `--no-llm`: API를 부르지 않고 템플릿만. 키가 없으면 경고 한 줄과 함께 템플릿으로 대신한다.
- 끝에 `LLM 작성 N건, 템플릿 M건`을 알려 준다. 템플릿이 섞이면 호출·검증이 실패한 것이다.

## 동작
- **LLM이 기본**이다. 호출 오류·시간 초과·JSON 형식 불일치·**입력에 없는 MAC/IP를 지어낸 응답**은
  그 경보만 규칙 기반 템플릿으로 대체하고 `source`("llm"/"template")에 남긴다.
- **권고만 한다.** 차단을 정하지 않고 SDN과 연결되어 있지 않다(`mode: approval`).
- **보내는 정보를 줄인다.** API에는 공격 종류·탐지기·점수·공격자 MAC/IP/포트·근거 특징만 간다.
  경보 ID·요약문·시각·실험 경로·피해자 정보는 보내지 않는다(`build_prompt`, 테스트로 고정).
- **정상 인프라 보호.** 지목된 MAC이 게이트웨이·DHCP 서버면 응답이 차단을 권해도
  권고를 "차단하지 말고 오탐 확인"으로 덮어쓴다.

## 검증 상태
- 호출 경로(프롬프트·응답 검사·실패 시 대체)는 가짜 클라이언트로 시험했다(테스트 27개).
- **실제 API 응답 검증은 키로 돌린 뒤에 이 절을 갱신한다**: 7건 결과, 지어낸 사실 여부, JSON 안정성, 응답 시간.

## 더 할 수 있는 것 (선택)
- 실시간 연결: `capture/live.py`나 `model/live_infer.py`가 경보를 쓸 때 `analyze()`를 호출해 대시보드·디스코드
  알림(`dashboard/notify.py`)에 붙인다. 차단 결정은 연결하지 않는다.
- 자동 모드(사람 승인 없이 차단)는 하지 않는다. 필요하면 별도 논의.
