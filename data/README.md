# data/ — 실험 기록

보고서와 부록의 수치를 다시 계산할 수 있도록, 실험마다 남긴 기록을 올려 둔다.
이름에 `real_`이 들어간 25개를 빼면 모두 실험망(Mininet 가상 LAN)에서 나온 것이다.

| 폴더 | 내용 |
|---|---|
| `runs/` | 실험 1회당 폴더 하나(607개, 12월 21~28일. 12월 27일 22:43~23:16의 29개는 부록 Q, 12월 28일의 40개는 부록 R의 재시험이고 패킷 파일 없이 돌렸다. 이름이 `large_`인 43개는 규모 확장 시험이라 패킷 파일을 처음부터 저장하지 않았다. 12월 27일 20:36~20:41의 6개도 패킷 파일 없이 돌렸다). `labels.jsonl`(공격 시각·공격자), `features_1s.jsonl`·`features_5s.jsonl`(1초·5초 특징), `alerts_*.jsonl`(규칙·AI·LLM 경보), `actions.jsonl`(SDN 차단·해제), `meta.json`(실험 설정). 피해 측정 실험에는 `impact.ndjson`도 있다 |
| `runs/*-real_*` | 실제 트래픽 재생 25회(보고서 4.9절). 부록 P의 9회와, 같은 캡처와 새 캡처 4개를 오탐 수정 뒤 코드로 다시 처리한 부록 Q의 13회(`*-real_v2_*`, `*-real_live_v2_*`), 부록 R에서 처음 받은 캡처 3개(`*-real_v3_fresh_*`). 공개된 실제 사용자 캡처(Stratosphere Laboratory, CTU-Normal-7·9·13·14·18·20·21·23·24·25·26·27·28·33)의 주소를 실험망에 맞게 바꿔 넣은 것이다. 특징·경보·설정만 있고 원본 패킷은 없다. 라벨이 없다(공격 없음). `real_live_`는 실시간 재생이라 `notices.jsonl`(이상 알림)이 있다. 기준 찾기 캡처 3개의 `*_before_fix.jsonl`은 규칙을 고치기 전의 경보와 차단 기록이다. 원 데이터: S. Garcia, Malware Capture Facility Project, https://stratosphereips.org |
| `normal_baseline/` | 공격 없이 정상 트래픽만 흘린 실험 (4.3절) |
| `demo_logs/` | 반복 리허설 결과 표. 12월 27일 표는 `eval/results/w15/rehearsals/`에 있다 |

**빠진 것.** 원본 패킷(`capture.pcap`)과 실행 로그는 올리지 않았다. 패킷 파일은 크고(가장 큰 것 111MB) GitHub 파일 크기 제한을 넘는다.
수치 계산에는 쓰지 않는다. 일부 패킷 파일은 제출 압축본의 같은 경로에 들어 있다.

**다시 계산하는 예.**

```bash
python3 eval/live_stats.py --md eval/results/w15/rehearsals/rehearsal-20261227-{all,all2}.md   # 부록 B
python3 eval/dhcp_join_table.py data/runs/*-dhcp_join_*                                         # 5절
```

`data/`의 다른 하위 폴더(실행 중 생기는 `sdn/`, `llm_logs/` 등)는 `.gitignore`로 계속 무시한다. 새 실험 기록은 자동으로 올라가지 않는다.
