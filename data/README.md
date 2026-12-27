# data/ — 실험 기록

보고서와 부록의 수치를 다시 계산할 수 있도록, 실험마다 남긴 기록을 올려 둔다.
모두 실험망(Mininet 가상 LAN)에서 나온 것이고, 실제 사용자의 트래픽은 없다.

| 폴더 | 내용 |
|---|---|
| `runs/` | 실험 1회당 폴더 하나(532개, 12월 21~27일. 이름이 `large_`인 43개는 규모 확장 시험이라 패킷 파일을 처음부터 저장하지 않았다). `labels.jsonl`(공격 시각·공격자), `features_1s.jsonl`·`features_5s.jsonl`(1초·5초 특징), `alerts_*.jsonl`(규칙·AI·LLM 경보), `actions.jsonl`(SDN 차단·해제), `meta.json`(실험 설정). 피해 측정 실험에는 `impact.ndjson`도 있다 |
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
