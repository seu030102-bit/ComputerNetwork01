# datasets/ — 공유용 실험망 데이터 (P2)

`data/`는 용량 때문에 저장소에 올리지 않으므로, 팀원이 쓸 데이터를 여기에 압축해 둡니다.

## w13_lab.tar.gz (13주차, 2026-12-01 수집)

- 공격 시나리오 14종(회피 8종 포함) × 10회 + 정상 60분 = 실험 146개. 라벨 검증 실패 0개([w13_verify.md](w13_verify.md))
- meta, labels, features, 규칙 경보만 담음(pcap 제외). 요약과 주의점은 [`docs/w13_collect.md`](../docs/w13_collect.md)
- 풀면 `data/w13_runs/<run_id>/`: `tar xzf datasets/w13_lab.tar.gz`

## lab-v1_public.tar.gz (14주차, 공개용 · pcap 포함)

w11_lab 21개 실험을 **개인정보를 뺀 pcap까지 포함해** 묶은 공개본입니다(6.0MB, 원본 pcap 421MB).
최종 보고서·발표에서 "데이터 공개"로 링크하거나 외부에 줄 때 이걸 쓰세요.

- 만든 방법: `python3 capture/publish.py --all --tar` ([capture/README.md](../capture/README.md) 14주차 절)
- TCP/UDP 페이로드는 같은 길이의 0 (실험 PC 폴더 목록·프로그램 버전 등 제거), DNS·DHCP는 특징 계산용으로 남김
- 공개본 pcap으로 특징을 다시 뽑으면 21개 실험 모두 원본과 같음 → 감사 결과 [public_audit.md](public_audit.md)
- 들어 있는 것: `lab-v1/runs/<run_id>/{capture.pcap, meta.json, labels.jsonl, features_*.jsonl}`, `lab-v1/dataset/*.csv`, `README.md`, `AUDIT.md`, `SHA256SUMS`

```bash
tar xzf datasets/lab-v1_public.tar.gz -C /tmp     # → /tmp/lab-v1/ (data/runs를 덮어쓰지 않게 따로 풂)
python3 rules/detect.py /tmp/lab-v1/runs/<run_id>   # 공개본으로도 규칙 탐지가 그대로 됨
python3 capture/clip.py /tmp/lab-v1/runs/<run_id>    # 그 경보들의 앞뒤 패킷 pcap
```

## w11_lab.tar.gz (11주차, 2026-11-21 수집)

- 공격 6종(arp_spoof, mac_flood, dhcp_starve, dhcp_rogue, port_scan, syn_flood) × 3회 + 정상 10분 × 3회 = 실험 21개
- 라벨 검증 결과: [w11_verify.md](w11_verify.md) (21개 전부 통과, 실패·경고 0)
- port_scan은 nmap `-n` 반영 후 다시 수집했습니다(이전 3회는 역방향 DNS 대기로 라벨이 12초 어긋나 교체).
  `-n` 이후 스캔이 0.3초 만에 끝나서 **port_scan 행은 실험당 1개(총 3개)** 뿐입니다. 학습용으로는 부족하니 공격 범위·속도 조정 후 추가 수집 예정.
- 원본 `capture.pcap`(421MB)은 빠져 있습니다. 필요하면 P2에게 요청하세요.

### 풀기 (저장소 루트에서)

```bash
tar xzf datasets/w11_lab.tar.gz        # → data/runs/<실험>/, data/dataset/
```

Windows PowerShell에서도 `tar xzf datasets\w11_lab.tar.gz`로 풀 수 있습니다.

### 들어 있는 것

| 경로 | 내용 | 쓰는 사람 |
|---|---|---|
| `data/runs/<run_id>/meta.json, labels.jsonl` | 실험 정보, 정답 구간 | 모두 |
| `data/runs/<run_id>/features_1s.jsonl, features_5s.jsonl` | 특징 (feat_host, feat_seg) | P4 `rules/detect.py`, P5 `eval/evaluate.py` |
| `data/dataset/host_{1s,5s}.csv, seg_{1s,5s}.csv` | 창마다 정답(`label`)을 붙인 학습용 표 | P3 |
| `data/dataset/verify.md` | 라벨 검증 결과 | |

CSV 열과 라벨 규칙은 [`capture/README.md`](../capture/README.md)의 "11주차" 절을 보세요.
학습/테스트는 같은 실험이 양쪽에 섞이지 않게 `run_id`(또는 `rep`)로 나눕니다.
