# 문서 안내

처음 보는 분은 **[최종 보고서](final_report_ko.md)** 하나만 읽으면 됩니다. 결과, 1차 제출 대비 개선, 한계, 재현 방법이 모두 들어 있습니다.
수치가 서로 다르면 최종 보고서를 기준으로 합니다. 실험 원자료는 [`eval/results/`](../eval/results/README.md)에 있습니다.

## 현재 문서

| 문서 | 내용 |
|---|---|
| [final_report_ko.md](final_report_ko.md) | **최종 보고서** (2026-12-27). 1절 요약과 1차 대비 개선, 4절 실험 결과, 7절 한계, 8절 재현 방법, 부록 A~N |
| [data-format.md](data-format.md) | 모듈끼리 주고받는 기록 형식 (특징, 라벨, 경보, 차단 기록). `common/records.py`가 이 형식을 검사함 |
| [llm-format.md](llm-format.md) | LLM 분석가의 입력과 출력 형식 |
| [demo.md](demo.md) | 시연 장면 목록과 영상 촬영 대본 |
| [examples/run-sample/](examples/run-sample) | 실험 한 번의 기록 예시 (data-format.md의 실제 예) |
| [figures/](figures) | 보고서와 README의 그림 |

## 이전 기록

작업 과정을 남긴 문서입니다. 당시 코드와 규칙 기준의 수치라 최종 수치와 다를 수 있고, 문서마다 첫머리에 그 사실을 적었습니다.

| 문서 | 내용 |
|---|---|
| [final_results.md](final_results.md) | 11~14주차 데이터셋과 규칙·AI 비교 표 (12월 21일까지, 보고서 부록 F) |
| [final_report.md](final_report.md) | 영어 보고서 (12월 9일판) |
| [submission_improvements.md](submission_improvements.md) | 12월 24일 제출 보완 보고서 (최종 보고서 1.1절로 합침) |
| [w13_collect.md](w13_collect.md) | 13주차 반복 수집과 리허설 기록 |
| [freeze.md](freeze.md) | 14주차 코드 동결 점검표 |
| [p1_llm_detect_request.md](p1_llm_detect_request.md) | LLM 실시간 탐지 실험 팀 내부 요청서 (완료, 결과는 보고서 6절) |
