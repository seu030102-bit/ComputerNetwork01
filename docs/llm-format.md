# LLM 경보 분석가 입출력 형식 (P5)

> **P4(송정훈)와 스키마 합의 필요** — P4 차단 정책 JSON 형식(§3)은 현재 비어 있음.

---

## 1. 입력 — API로 보내는 JSON (`build_prompt()` 기준)

경보 한 건에서 필요한 필드만 뽑아 JSON 문자열로 직렬화해 user 메시지로 보낸다.
경보 ID·요약·시각·실험 경로·피해자 정보 등 불필요한 필드는 보내지 않는다.

### 보내는 필드

| 필드 | 타입 | 예시 | 설명 |
|---|---|---|---|
| `attack` | string | `"arp_spoof"` | 공격 종류 (rule/AI 모두 동일 레이블) |
| `detector` | string | `"rule"` | 탐지기 (`rule` / `ai` / `hybrid`) |
| `score` | float | `0.93` | 탐지 확신도 (0–1) |
| `win` | int | `1` | 특징 집계 창 크기 (초; 1 또는 5) |
| `attacker.mac` | string\|null | `"00:00:00:00:00:04"` | 공격자 MAC (없으면 null) |
| `attacker.ip` | string\|null | `"10.0.0.4"` | 공격자 IP (없으면 null) |
| `attacker.port` | int\|null | `4` | 공격자 스위치 포트 (없으면 null) |
| `evidence` | object | `{"arp_ip_conflicts": 3, ...}` | 근거 특징; AI 경보는 `top_features` 상위 4개 포함 |

### 보내지 않는 필드

`alert_id`, `summary`, `ts`, `feature_ts`, `start_ts`, `end_ts`, `run_id`, `victim`, `type`
(식별자·개인 정보·실험 경로 보호 목적)

### 예시

```json
{
  "attack": "arp_spoof",
  "detector": "rule",
  "score": 1.0,
  "win": 1,
  "attacker": {"mac": "00:00:00:00:00:04", "ip": "10.0.0.4", "port": 4},
  "evidence": {"arp_ip_conflicts": 3, "arp_rep_unsolicited": 7}
}
```

---

## 2. 출력 — 모델이 반환하는 JSON (`parse_llm_json()` 기준)

모델은 JSON만 출력한다(코드 블록·설명 금지). `parse_llm_json()`이 아래 형식을 검증하고,
형식이 어긋나면 None → 규칙 기반 템플릿으로 대체한다.

### 모델이 반환하는 필드

| 필드 | 타입 | 제약 | 설명 |
|---|---|---|---|
| `summary` | string | 비어 있으면 안 됨, 최대 400자로 자름 | 한국어 경보 설명 |
| `evidence_points` | list[string] | 최대 4개, 각 최대 120자 | 근거 포인트 |
| `confidence` | string | `"높음"` / `"중간"` / `"낮음"` | 신뢰도 |
| `recommendation` | string | 비어 있으면 안 됨, 최대 400자로 자름 | 대응 권고 |

### P5가 추가하는 메타 필드 (최종 결과 dict)

| 필드 | 값 | 설명 |
|---|---|---|
| `source` | `"llm"` / `"template"` | 어느 경로에서 작성했는지 |
| `mode` | `"approval"` (고정) | 차단 여부를 결정하지 않음 |
| `alert_id` | 원본 경보 ID | 대조용 |
| `attack` | 원본 공격 종류 | — |
| `warnings` | list[string] | 인프라 보호·이미 차단 등 주의사항 |
| `analysis_ts` | float (unix time) | 분석 수행 시각 (dashboard 저장 시 추가) |

### 예시 (최종 결과)

```json
{
  "alert_id": "rule-000001",
  "attack": "arp_spoof",
  "mode": "approval",
  "source": "llm",
  "summary": "00:00:00:00:00:04(10.0.0.4)가 다른 호스트의 IP를 자기 MAC으로 알리는 ARP 응답을 보냄.",
  "evidence_points": ["다른 호스트가 쓰는 IP를 주장한 횟수 3", "요청 없는 ARP 응답 수 7"],
  "confidence": "높음",
  "recommendation": "공격자 MAC·포트를 차단하고, 피해 호스트의 ARP 표를 확인한다.",
  "warnings": [],
  "analysis_ts": 1796100045.3
}
```

---

## 3. P4 차단 정책 JSON (미작성 — P4 담당)

> **P4(송정훈)와 합의 후 채울 것.** 현재 차단 결정은 SDN과 연결되어 있지 않다.

---

## 4. 안전 규칙

- **실험망 전용**: 이 형식으로 보내는 데이터는 Mininet 실험 경보에만 사용한다.
- **외부망 공격 생성 금지**: 모델은 실제 공격 패킷·코드·방법을 생성해서는 안 된다.
- **권고만 (차단 결정 없음)**: `mode: "approval"` 고정. 차단 여부는 사람이 판단한다.
- **입력에 없는 MAC·IP 거부**: `invented_ids()` 검사에서 걸리면 템플릿으로 대체한다.
- **정상 인프라 보호**: 게이트웨이·DHCP 서버가 지목되면 무조건 "차단 금지" 권고로 덮어쓴다.

---

<!-- source: llm/analyst.py build_prompt(), parse_llm_json(), _apply_infra_guard() -->
