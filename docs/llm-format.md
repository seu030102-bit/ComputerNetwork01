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

## 3. P4 차단 정책 JSON

LLM 탐지 모드(`llm/detect.py`)의 출력이다. 검사기(`llm/guard.py`)를 통과한 명령만 SDN inbox로 간다.

| 필드 | 값 | 설명 |
|---|---|---|
| `decision` | `attack` / `normal` | 이 창의 판정 |
| `attack` | 공격 이름 또는 `null` | `decision=attack`일 때만 |
| `confidence` | 0~1 | 확신도 |
| `action` | `block` / `unblock` / `hold` | 스위치에 요청할 동작 |
| `target.mac` | MAC 또는 `null` | 차단·해제 대상 |
| `target.port` | 포트 또는 `null` | MAC이 없을 때 포트 차단 |
| `reason` | 문자열 | 짧은 사유 |

검사 규칙:
- 입력·실험망에 없는 MAC/IP는 버린다
- 게이트웨이·DHCP 서버는 차단하지 않는다
- 특징 창의 호스트·포트와 다른 대상은 버린다
- `normal`인데 `block`이면 버린다
- 호출 실패·형식 오류·검사 실패 시 기존 규칙 탐지로 대체한다

SDN은 지금처럼 inbox의 `alert`면 `block`, `cmd=unblock`이면 해제한다. LLM이 OpenFlow를 직접 쓰지 않는다.

---

## 4. 안전 규칙

- **실험망 전용**: 이 형식으로 보내는 데이터는 Mininet 실험 경보에만 사용한다.
- **외부망 공격 생성 금지**: 모델은 실제 공격 패킷·코드·방법을 생성해서는 안 된다.
- **분석가 모드**: `llm/analyst.py`는 `mode: "approval"`로 설명·권고한다.
- **탐지 모드**: `llm/detect.py`는 검사기를 통과한 `block`/`unblock`만 SDN inbox에 넣는다.
- **입력에 없는 MAC·IP 거부**: `invented_ids()` 검사에서 걸리면 템플릿으로 대체한다.
- **정상 인프라 보호**: 게이트웨이·DHCP 서버가 지목되면 무조건 "차단 금지" 권고로 덮어쓴다.

---

## 5. 경보 컨텍스트 슬라이스 (P2, `capture/llm_context.py`)

§1 입력에 `context`를 덧붙인 형식이다. §1 필드는 이름·의미를 바꾸지 않는다(P3 triage·P5 분석가 공용).
`llm/analyst.py --context`면 이 dict를 그대로 user 메시지로 보낸다(없으면 §1 그대로).

| 필드 | 설명 |
|---|---|
| `context.scope` | `host`(공격자 MAC 기준) / `port`(mac_flood·dhcp_starve, 또는 공격자 MAC이 없는 경보: 스위치 포트 기준) |
| `context.series` | 경보 근거 창 앞 3개·뒤 1개. `t` = 근거 창 기준 **상대 초**. 공격 종류에 맞는 특징 중 0이 아닌 값만 |
| `context.baseline` | 같은 대상의 이전 창(최대 30개) 중앙값 = 평소 수준. 이전 창이 없으면 없음 |
| `context.lan` | 근거 창 시점 `active_hosts`, `pkts`, `attacker_share`(공격자 패킷 비율) |
| `context.related` | ±10초 안의 다른 경보(같은 공격자 또는 같은 공격) 최대 5개: `t`, `detector`, `attack`, `score` |
| `context.blocked` | 경보 전에 같은 대상이 이미 `block`/`pre_drop`된 경우 `{action, t}` |
| `context.trimmed` | 용량 상한 때문에 뺀 항목 |

공격별 특징: arp_spoof `arp_req/rep/grat/rep_unsolicited/ip_claims/ip_conflicts`, dhcp_rogue `dhcp_offer/ack`,
port_scan `tcp_syn, dst_ips, dst_ports, tcp_rst_in, icmp_unreach_in, tcp_synack_in`, syn_flood `bytes, tcp_syn, tcp_synack_in, dst_ips, top_dst_share`,
dns_spoof `dns_resp`, mac_flood `src_macs, new_src_macs`, dhcp_starve `dhcp_discover, dhcp_chaddrs, dhcp_offer, dhcp_servers` (모두 `pkts` 포함).

### 용량·개인정보 제한

- **상한 1500자**(JSON, 약 500 토큰). 넘으면 `related` → `baseline` → `lan` → 근거 창에서 먼 `series` 창 → evidence의 목록·객체 순으로 뺀다.
  근거 창(`t=0`)과 §1 숫자 필드는 끝까지 남긴다. w13 경보 408건 기준 평균 675자, 최대 1022자(syn_flood), 줄인 경보 0건.
- **보내지 않는 것**: 절대 시각, 경보 ID, 요약문, 피해자, 실험 경로·run_id, `extra`(모델 전용 벡터), 패킷 내용·pcap.
- **MAC/IP**: 공격자 것만 그대로(차단 대상 확인·`invented_ids` 검사용). 나머지는 `meta.json` 역할로
  `gateway`, `dhcp_server`, `client-N`, 모르는 값은 `other-N`. 지목되지 않은 공격자 역할도 `client-N`으로 숨긴다.

### 예시 (arp_spoof, w13 실험)

```json
{"attack": "arp_spoof", "detector": "rule", "score": 1.0, "win": 1,
 "attacker": {"mac": "00:00:00:00:00:04", "ip": "10.0.0.4", "port": 4},
 "evidence": {"arp_ip_conflicts": 1, "arp_rep_unsolicited": 2},
 "context": {"scope": "host",
  "series": [{"t": -3.0, "pkts": 3},
             {"t": 0.0, "pkts": 5, "arp_req": 3, "arp_rep": 2, "arp_rep_unsolicited": 2, "arp_ip_claims": 1, "arp_ip_conflicts": 1},
             {"t": 1.0, "pkts": 2, "arp_rep": 2, "arp_rep_unsolicited": 2, "arp_ip_claims": 1, "arp_ip_conflicts": 1}],
  "baseline": {"pkts": 3},
  "lan": {"active_hosts": 5, "pkts": 240, "attacker_share": 0.02},
  "related": [{"t": 10.0, "detector": "rule", "attack": "arp_spoof", "score": 1.0}]}}
```

---

<!-- source: llm/analyst.py build_prompt(), parse_llm_json(), _apply_infra_guard() -->
