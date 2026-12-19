# W14 실험 노트 — 규칙·AI·혼합 3자 비교 2차본 (회피 공격 포함)

작성: P5 (Sangeon Park) · 2026-12-08

---

## 재현 명령

```bash
# 1. AI 모델 학습 (w11 실험 데이터, kitsune 제외)
python3 model/train.py --all --exclude-run kitsune --tag w11
# → model/rf_w11.joblib, model/metrics_w11.json

# 2. w13 전체 AI 추론
for d in data/w13_runs/*/; do
  python3 model/infer.py "$d" --model model/rf_w11.joblib
done

# 3. w13 혼합 경보 생성 (OR 모드, 결과 폴더 기준)
for d in data/w13_runs/*/; do
  python3 eval/hybrid.py "$d" --mode or
done

# AND 모드 — NOTES 표에만 사용, 결과 폴더는 OR 기준 유지
for d in data/w13_runs/*/; do
  python3 eval/hybrid.py "$d" --mode and
done

# 4. w14 보고서 생성 (시나리오별 집계)
python3 eval/report.py data/w13_runs/*/ --week w14 --group scenario --out eval/results/w14
```

---

## Table 1 — 시나리오 × 탐지기 탐지율 / TP / FP

> 각 시나리오 10개 실험 (normal 6개). 혼합은 OR 모드.

| 시나리오 | 탐지기 | 탐지율 | TP | FP |
|---|---|---|---|---|
| arp_spoof | rule | 10/10 | 40 | 0 |
| arp_spoof | ai | 10/10 | 40 | 0 |
| arp_spoof | hybrid | 10/10 | 40 | 0 |
| arp_spoof_slow | rule | 10/10 | 60 | 0 |
| arp_spoof_slow | ai | 10/10 | 60 | 0 |
| arp_spoof_slow | hybrid | 10/10 | 60 | 0 |
| dhcp_rogue | rule | 10/10 | 34 | 0 |
| dhcp_rogue | ai | 10/10 | 34 | 0 |
| dhcp_rogue | hybrid | 10/10 | 34 | 0 |
| dhcp_starve | rule | 10/10 | 34 | 0 |
| dhcp_starve | ai | 10/10 | 40 | 5 |
| dhcp_starve | hybrid | 10/10 | 40 | 5 |
| **dhcp_starve_slow** | rule | **0/10** | 0 | 0 |
| **dhcp_starve_slow** | ai | 10/10 | 70 | 36 |
| **dhcp_starve_slow** | hybrid | 10/10 | 70 | 36 |
| mac_flood | rule | 10/10 | 20 | 0 |
| mac_flood | ai | 10/10 | 30 | 0 |
| mac_flood | hybrid | 10/10 | 30 | 0 |
| **mac_flood_slow** | rule | **0/10** | 0 | 0 |
| **mac_flood_slow** | ai | 10/10 | 70 | 0 |
| **mac_flood_slow** | hybrid | 10/10 | 70 | 0 |
| mixed_arp_spoof | rule | 10/10 | 60 | 0 |
| mixed_arp_spoof | ai | 10/10 | 60 | 0 |
| mixed_arp_spoof | hybrid | 10/10 | 60 | 0 |
| **mixed_attack** | rule | **0/10** | 0 | 0 |
| **mixed_attack** | ai | **0/10** | 0 | 0 |
| **mixed_attack** | hybrid | **0/10** | 0 | 0 |
| mixed_syn_flood | rule | 10/10 | 60 | 0 |
| mixed_syn_flood | ai | 5/10 | 5 | 0 |
| mixed_syn_flood | hybrid | 10/10 | 62 | 0 |
| normal | rule | — | 0 | 0 |
| normal | ai | — | 0 | 0 |
| normal | hybrid | — | 0 | 0 |
| port_scan | rule | 10/10 | 10 | 0 |
| port_scan | ai | 10/10 | 10 | 6 |
| port_scan | hybrid | 10/10 | 10 | 6 |
| **port_scan_slow** | rule | **0/10** | 0 | 0 |
| **port_scan_slow** | ai | **0/10** | 0 | 0 |
| **port_scan_slow** | hybrid | **0/10** | 0 | 0 |
| syn_flood | rule | 10/10 | 30 | 0 |
| syn_flood | ai | 10/10 | 30 | 0 |
| syn_flood | hybrid | 10/10 | 30 | 0 |
| syn_flood_slow | rule | 10/10 | 60 | 0 |
| syn_flood_slow | ai | 10/10 | 69 | 0 |
| syn_flood_slow | hybrid | 10/10 | 69 | 0 |

---

## 주요 발견

### 회피 4종 합계

회피 공격 4개 시나리오(각 10회, 합계 40회)에서 탐지기별 성능.

| 탐지기 | 탐지율 | AI 평균 탐지 시간 |
|---|---|---|
| rule | 0/40 | — |
| ai | 20/40 | mac_flood_slow 1.32 s, dhcp_starve_slow 1.21 s |
| hybrid (OR) | 20/40 | — |

- rule은 4종 모두 임계치 미달로 경보 0.
- AI는 `mac_flood_slow`(10/10)·`dhcp_starve_slow`(10/10)를 탐지하고,
  `mixed_attack`·`port_scan_slow`는 두 탐지기 모두 미탐.
- 혼합(OR)은 AI 결과를 그대로 흡수하므로 AI와 동률.

### 회피 공격 (slow/mixed) — 탐지기별 대응

| 시나리오 | 규칙 | AI | 혼합(OR) |
|---|---|---|---|
| dhcp_starve_slow | ❌ 0/10 | ✅ 10/10 | ✅ 10/10 |
| mac_flood_slow | ❌ 0/10 | ✅ 10/10 | ✅ 10/10 |
| mixed_attack | ❌ 0/10 | ❌ 0/10 | ❌ 0/10 |
| port_scan_slow | ❌ 0/10 | ❌ 0/10 | ❌ 0/10 |

- **slow 변형**: 규칙 임계치를 우회하는 저속 공격은 AI 단독으로만 탐지 가능.
  OR 혼합은 AI 결과를 그대로 흡수하므로 동일하게 탐지.
- **mixed_attack / port_scan_slow**: 규칙도 AI도 모두 놓침 — 두 탐지기가 모두 없는 패턴.
  14주차 P3 가중치 작업 또는 추가 특징 엔지니어링 필요.
- **mixed_syn_flood**: OR 혼합이 rule(10/10)의 커버리지를 보완해 AI 단독(5/10)보다 우수.

### 혼합 OR vs AND 비교

`eval/hybrid.py --mode and`를 w13 전체에 적용해 `report.py --group scenario`로 재집계.
AND 모드는 규칙과 AI가 같은 공격을 5초 이내에 모두 냈을 때만 경보.

| 시나리오 | OR 탐지율 | OR FP | AND 탐지율 | AND FP |
|---|---|---|---|---|
| arp_spoof | 10/10 | 0 | 10/10 | 0 |
| arp_spoof_slow | 10/10 | 0 | 10/10 | 0 |
| dhcp_rogue | 10/10 | 0 | 10/10 | 0 |
| dhcp_starve | 10/10 | 5 | 10/10 | **0** |
| **dhcp_starve_slow** | **10/10** | 36 | **0/10** | **0** |
| mac_flood | 10/10 | 0 | 10/10 | 0 |
| **mac_flood_slow** | **10/10** | 0 | **0/10** | 0 |
| mixed_arp_spoof | 10/10 | 0 | 10/10 | 0 |
| mixed_attack | 0/10 | 0 | 0/10 | 0 |
| mixed_syn_flood | 10/10 | 0 | **3/10** | 0 |
| normal | — | 0 | — | 0 |
| port_scan | 10/10 | 6 | 10/10 | **0** |
| port_scan_slow | 0/10 | 0 | 0/10 | 0 |
| syn_flood | 10/10 | 0 | 10/10 | 0 |
| syn_flood_slow | 10/10 | 0 | 10/10 | 0 |

**AND의 효과와 대가**: AND는 FP를 완전히 제거하지만(dhcp_starve 5→0, dhcp_starve_slow 36→0,
port_scan 6→0), 규칙이 임계치를 맞추지 못한 `dhcp_starve_slow`·`mac_flood_slow`는
탐지율 10/10 → 0/10으로 역행한다. 이는 AND 조건을 위한 규칙 경보가 없기 때문이다.
`mixed_syn_flood`도 10/10 → 3/10으로 감소. 느린 공격 환경에서는 AND 모드가 적합하지 않다.

전체 경보 수: OR 622건, AND 338건.

### 오탐 (정상 구간)

**정상 6개 실험(합계 60분): 규칙·AI·혼합 모두 FP=0.**

Table 1의 FP(5·36·6)는 정상 구간 오탐이 아니라 **공격 구간 안에서 공격 종류를 잘못 붙인
경보**다. `eval/evaluate.py`의 `classify_alert()`는 경보의 `attack` 필드와 label의 `attack`
이 다르면 FP로 분류한다(`lab["attack"] != a["attack"]`).

```python
# evaluate.py:52-62
def classify_alert(a, labels):
    lab = _in_attack(a["ts"], labels)      # 시각이 공격 구간 안이더라도
    if lab is None or lab["attack"] != a["attack"]:  # attack 불일치 → FP
        ...
    return "tp", lab
```

- `dhcp_starve` FP=5, `dhcp_starve_slow` FP=36: AI가 `attack="dhcp_rogue"`로 발보했으나
  해당 시각의 label은 `dhcp_starve`. DHCP Starvation 시 Discover 폭주 패턴이 Rogue DHCP
  서버의 Offer 패턴과 혼동된 것.
- `port_scan` FP=6: AI가 `attack="syn_flood"`로 발보했으나 해당 시각의 label은 `port_scan`.
  포트 스캔 중 TCP SYN 패킷이 집중되는 구간을 SYN Flood로 오인한 것.

두 경우 모두 같은 공격 구간 안에서 공격 종류 오분류이며, 정상 트래픽에 대한 오탐이 아니다.

### 해석

**AI가 탐지한 회피 공격 2종(mac_flood_slow·dhcp_starve_slow)은 가짜 MAC을 쓰기 때문에
공격자를 특정할 수 없어 SDN 차단으로 이어지지 않는다.**  
`docs/w13_collect.md` 데모 리허설 결과: `mac_flood`·`dhcp_starve`는 탐지되어도 차단 없음
으로 판정됐다. `capture/features.py`는 입력 포트를 출발지 MAC으로 조회하는데, meta에 없는
MAC은 `sw`·`port`가 비어 있고, `sdn/policy.py`는 MAC과 port가 모두 없으면 차단을 건너뛴다.
이 문제는 느린 변형에서도 동일하다. 해결 방법(스위치 포트별 캡처 등)은 P2·P4 과제다.

**mixed_syn_flood에서 OR 혼합이 AI 단독보다 우수한 이유**: AI는 5/10만 탐지하지만 규칙이
10/10을 커버하므로, OR 혼합은 두 탐지기의 합집합으로 10/10을 달성한다. 혼합 탐지기의 보완
효과가 명확히 나타나는 사례다.

---

## 한계

- **port_scan_slow 라벨 오프셋**: `docs/w13_collect.md`에 따르면 port_scan_slow 10개 실험은
  공격 흔적이 라벨 시작보다 약 30초 늦게 시작하고 약 15초 일찍 끝난다. 현재 라벨 구간에
  흔적 없는 창이 포함되어 AI가 학습·추론 시 신호 없는 구간을 공격으로 판단해야 하는 상황이다.
  라벨 보정 또는 흔적 기반 세분화가 필요하다(P2·P3 과제).

- **단일 토폴로지·단일 공격자**: 146개 실험 모두 같은 토폴로지(h1–h4, s1)와 공격자 h4로만
  수집됐다. 10회 모두 같은 결과이지만 다른 망에서도 동일한 성능이 보장된다는 근거는 될 수 없다.

- **AI 학습 데이터 소규모**: rf_w11 모델은 w11의 21개 실험(시나리오 7종)만으로 학습됐다.
  w13의 slow/mixed 변형(7종)은 훈련셋에 없어, 모델이 w11에서 보지 못한 패턴을 일반화하는
  능력에 의존하고 있다.

---

## 출력 파일

| 파일 | 설명 |
|---|---|
| `summary.md` | 시나리오별 탐지 성능 요약 표 |
| `detect_rate.png` | 시나리오별 탐지율 막대 차트 |
| `detect_time.png` | 시나리오별 평균 탐지 시간 차트 |
| `false_pos.png` | 정상 구간 오탐 차트 |
| `report.html` | 실험 카드 보고서 (차트 내장) |
| `NOTES.md` | 이 파일 |
