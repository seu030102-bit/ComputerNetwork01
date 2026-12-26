# dashboard/ — 대시보드와 알림 (P5)

실험 결과(경보)를 사람이 보기 좋게 보여주고, 디스코드로 알립니다.
데이터 로딩은 `load.py`(순수 함수, Streamlit 불필요)에 모여 있어 테스트가 쉽습니다.

## 구성

| 파일 | 내용 | 의존성 |
|---|---|---|
| `load.py` | 실험 폴더 → 요약·경보 표 | 표준 라이브러리만 |
| `app.py` | Streamlit 대시보드(경보 목록·탐지기별 집계·호스트) | streamlit |
| `notify.py` | 디스코드 웹훅 알림 (기본 미리보기) | 표준 라이브러리만 |

## 대시보드 실행

Streamlit은 시스템 numpy와 충돌해서 **전용 venv**에 설치합니다(탐지 파이프라인과 분리).

```bash
python3 -m venv ~/.venvs/dash
~/.venvs/dash/bin/pip install streamlit requests
~/.venvs/dash/bin/streamlit run dashboard/app.py --server.address localhost
# 브라우저에서 http://localhost:8501
```

대시보드는 JSONL 파일만 읽으므로, 탐지 파이프라인(scapy/sklearn)이 도는 시스템 파이썬과
섞이지 않습니다.

## 디스코드 알림

```bash
# 미리보기(기본): 전송 없이 보낼 내용만 출력 — 외부로 아무것도 안 나감
python3 dashboard/notify.py data/runs/<run_id>

# 실제 전송: 각자 디스코드에서 웹훅 URL 발급 후
export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."
python3 dashboard/notify.py data/runs/<run_id> --send
```

⚠️ 웹훅 URL은 비밀입니다. 저장소·채팅에 올리지 마세요.

## 구성 (12주차 추가)

| 함수/상수 | 내용 |
|---|---|
| `ACTION_FILE` | `"actions.jsonl"` 상수 |
| `action_rows(run_dir)` | SDN 차단 기록 → 표 행 |
| `file_sizes(run_dir)` | 경보·행동 파일 크기 → 갱신 감지용 |
| `is_live(run_dir, threshold=60)` | 최근 N초 내 경보·행동 파일 변경 여부 |
| `is_running(run_dir)` | 실험이 지금 도는 중인지 (`meta.json`은 끝날 때 생김) |
| `load_actions(run_dir)` | 차단 기록. 도는 중이면 컨트롤러가 쓰는 파일에서 바로 읽음 |
| `blocked_now(actions, now)` / `request_unblock(mac, port)` | 지금 막힌 대상 / 해제 요청 |
| `clip_rows(run_dir)` / `traffic_rows(run_dir)` | 경보 앞뒤 패킷 파일 / 초당 패킷 수 |

## 차단 해제와 패킷 내려받기

- **차단 해제:** 도는 중인 실험의 "지금 차단 중"에서 버튼을 누르면 `data/sdn/admin.jsonl`에 해제 명령을 쓰고, 컨트롤러가
  0.2초 안에 읽어 규칙을 지운다. 이 파일로는 해제만 할 수 있다. 공격이 계속되면 다시 막힌다.
- **패킷 내려받기:** `run_demo.sh ... --live --clip`으로 실행하면 경보마다 앞뒤 5초 패킷을 저장하고, 대시보드에서 받을 수 있다.
- **알 수 없는 이상:** `run_demo.sh ... --anomaly`로 실행하면 규칙과 AI가 설명하지 못한 이상을 노란 알림으로 보여 준다.
  경보 수에 넣지 않고, 자동으로 막지도 않는다(`model/anomaly.py`).
- **사건 보고서:** 경보, 차단, 이상 기록을 공격한 곳별로 묶은 문서를 내려받는다. 명령으로는
  `python3 eval/incident.py data/runs/<실험>`. 정답 라벨은 읽지 않는다.
- 대시보드에는 로그인 기능이 없다. 실험 PC 안에서만 켠다(`--server.address localhost`).

## 자동 갱신 동작

- 사이드바 **"실시간 자동 갱신"** 체크박스 (기본 ON)
- 갱신 주기 슬라이더: 2~30초 (기본 5초)
- 경보·행동 파일 크기를 세션 상태에 보관해 변화 감지 → `🔄 갱신됨` 뱃지
- 도는 중인 실험(`is_running`) 감지 시 → `🔴 LIVE` 뱃지, 목록에서 자동 선택
- `actions.jsonl` (SDN 차단 결과) 별도 테이블로 표시

## 검증 상태 (2026-11-24)

- ✅ `load.py` / `notify.format_alert`: `tests/test_dashboard.py` 16 → 121 전체 통과
- ✅ `file_sizes`, `is_live`, `action_rows` 단위 테스트 (9개) 추가
- ✅ `notify.py` 미리보기: 실제 arp_spoof 경보를 디스코드 payload로 변환 확인(전송 안 함)
- ✅ `app.py`: 전용 venv에서 headless 실행 시 정상 기동(HTTP 200)
