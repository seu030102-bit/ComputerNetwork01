# 코드 동결 점검표 (P1, 14주차)

14주차 완료 기준: **최종 성능표와 대응 시간표 확정, README대로 따라 하면 재현됨.**
동결 뒤에는 문서와 결함 수정만 받습니다.

## 1. 동결 전에 끝낼 것

상태는 2026-12-01 기준입니다. 동결 회의 때 갱신합니다.

| 항목 | 담당 | 상태 |
|---|---|---|
| 규칙·AI·혼합 3자 비교 머지 (PR #14) | 박상언 | 검토 대기 |
| 사전 차단 머지 (PR #13) — 아래 확인 항목 포함 | 송정훈 | 검토 대기 |
| 공격별 10회 반복 + 정상 60분 데이터 공유 | 조현성, 김욱 | 수집 완료(`docs/w13_collect.md`), 공유 전 |
| `mac_flood`·`dhcp_starve` 차단 (경보에 `port`가 없음) | 김욱, 송정훈 | 리허설 `--set all`에서 실패 확인 |
| 반복 데이터로 비교표 다시 만들기 (회피 공격 포함) | 박상언, 최대환 | 데이터 대기 |
| 실험망 추가 학습, SHAP, 실시간 추론 | 최대환 | 저장소에 없음 |
| 대응 시간표 (공격 → 탐지 → 차단) | 박상언 | 실시간 실험 필요 |
| 차단 뒤 반복 경보 처리 | 김욱 | PR #15에서 억제 처리(머지됨) |
| LLM 분석가를 범위에 넣을지, 담당자 | 전원 | 미정 |

### PR #13 확인 항목 (2026-12-06, Mininet 실측 `sdn/preblock_check.py`)

수정 전 코드는 8개 중 6개 FAIL, 수정 후 8개 PASS. 항목별 결과:

- [x] 학습 전달 규칙이 설치된 뒤에도 ARP가 컨트롤러에 오는가 → 우선순위 5 흐름으로 항상 옴
- [x] 고정 IP인 게이트웨이보다 공격자의 ARP 응답이 먼저 오면 → 게이트웨이를 포트까지 사전 등록, 공격자만 pre_drop
- [x] ARP 요청(request)에 가짜 발신자를 넣으면 막히는가 → 막음
- [x] 이더넷 발신 MAC과 ARP 본문 MAC이 다르면 → 진짜 발신자(이더넷)만 막고 죄 없는 호스트는 통신 유지
- [x] 차단 만료, 포트 기준 해제, pre_drop 해제 → 실측 통과
- [ ] DHCP ACK가 컨트롤러에 와서 대응표가 만들어지는가 → 흐름과 `chaddr` 파싱은 고쳤으나
  **실제 DHCP 교환으로는 아직 확인 못 함** (단위 테스트는 통과)

## 2. 동결 당일 확인

새로 clone한 폴더에서 실행합니다.

```bash
git clone https://github.com/seu030102-bit/ComputerNetwork01.git freeze-check
cd freeze-check && export PYTHONPATH=$PWD
python3 -m unittest discover -s tests
sudo python3 env/selfcheck.py
sudo ./integration_test.sh --all
sudo python3 env/rehearsal.py --set all
tar xzf datasets/w11_lab.tar.gz
```

- [ ] 위 명령이 README에 적힌 설치만으로 통과 (이미 패키지가 깔린 PC가 아닌 **새 Ubuntu**에서 한 번)
- [ ] 최종 성능표·대응 시간표를 만든 명령과 데이터가 문서에 있음
- [ ] 저장소에 pcap, 모델 파일, 웹훅 URL, API 키가 없음
- [ ] README의 기술 스택·일정이 실제와 같음

## 3. 동결 표시

전원 합의 후 팀장이 실행합니다. 태그를 올린 뒤 바뀌는 것은 PR 설명에 이유를 적습니다.

```bash
git tag -a freeze-w14 -m "14주차 코드 동결"
git push origin freeze-w14
```
