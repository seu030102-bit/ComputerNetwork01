"""실시간 AI 추론 (P3, 12주차).

실시간 캡처(capture/live.py, P2)가 features_1s/5s.jsonl 끝에 한 줄씩 붙이는 특징을
capture/follow.py 로 따라 읽어, 기록이 들어오는 즉시 AI로 판정하고 alerts_ai.jsonl 에
경보를 한 줄씩 추가합니다(data-format §5). 판정 로직은 오프라인 model/infer.py 와 같은
AiDetector 입니다. 판정 1회 소요 시간과 경보 지연을 재서 ai_timing.json 에 남깁니다.

    # 터미널 1: 실시간 캡처 + 규칙 (P2)
    sudo PYTHONPATH=$PWD python3 capture/live.py --auto --rules
    # 터미널 2: 실시간 AI (터미널 1과 같은 때 띄움. 실험 폴더를 root가 만들므로 sudo 필요,
    #          끝나면 만든 파일은 원래 사용자 소유로 돌려줌. SHAP 근거를 원하면 python3 대신
    #          shap을 설치한 가상환경의 python, model/README.md "사용")
    sudo PYTHONPATH=$PWD python3 model/live_infer.py --auto
    # 터미널 3: 실험
    sudo python3 env/run.py arp_spoof

    # 이미 끝난 실험으로 판정 속도만 재기 (캡처 없이)
    python3 model/live_infer.py --run-dir data/runs/<run_id> --replay

옵션
  --auto           시작 뒤에 생긴 가장 새 실험 폴더를 따라감 (live.py --auto 와 같이 씀)
  --run-dir DIR    따라갈 실험 폴더를 직접 지정
  --replay         이미 다 쓰인 특징 파일을 처음부터 판정하고 끝냄 (속도 측정용)
  --model FILE     기본 model/rf.joblib (train.py 를 --tag 없이 돌린 모델)
  --threshold P    공격 확률이 이 값 이상이면 경보 (기본 0.5)
  --thresholds F   공격 종류별 임계치 JSON (model/tune.py 출력, 예: model/thresholds.json)
  --inbox FILE     경보를 SDN 컨트롤러 inbox에도 추가 (공격자 자동 차단)
  --actions FILE   SDN actions.jsonl. 이미 막힌 대상의 반복 경보는 alerts_ai_suppressed.jsonl 에만
                   (live.py --actions 와 같은 규칙, capture/blocked.py). 기본: --inbox 옆 actions.jsonl
  --iface IF       이 인터페이스가 사라지면(실험 끝) 남은 줄을 판정하고 끝냄 (기본 mon0)
  --idle-timeout S 새 줄이 S초 동안 없으면 끝냄 (기본 30, --replay 는 1)

측정값 (ai_timing.json, 끝날 때 요약 출력)
  decision_ms     판정 1회(특징 → 확률) 시간. 기록 한 줄마다 잼
  explain_ms      경보 하나의 SHAP 근거 계산 시간 (경보가 날 때만, 13주차)
  alert_delay_ms  창이 끝난 시각(기록의 ts) → AI 경보를 쓴 시각. 캡처 지연 + 판정 시간
  feature_lag_ms  창이 끝난 시각 → 특징이 파일에 쓰인 시각 (live.py가 extra.lag_ms에 기록)
"""

from __future__ import annotations

import argparse
import json
import signal
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.follow import follow_many  # noqa: E402
from common.records import write  # noqa: E402
from model.infer import AiDetector, known_from_run, load_thresholds  # noqa: E402


def stats(xs: list[float]) -> dict:
    if not xs:
        return {"n": 0}
    s = sorted(xs)
    return {"n": len(s), "mean": round(statistics.fmean(s), 3),
            "median": round(s[len(s) // 2], 3),
            "p95": round(s[min(len(s) - 1, int(len(s) * 0.95))], 3),
            "max": round(s[-1], 3)}


def known_hosts(run_dir: Path) -> set[str] | None:
    """진짜 호스트 MAC. 실시간에는 meta.json이 실험 끝에 생기므로 env/hosts.py를 씀(P2와 같음)."""
    known = known_from_run(run_dir)
    if known is not None:
        return known
    try:
        from env.hosts import HOSTS
        return {h.mac for h in HOSTS}
    except Exception:
        return None


def legit_dhcp_hosts(run_dir: Path) -> set[str]:
    """정상 DHCP 서버 MAC (15주차 확장 특징 legit_dhcp). meta.json이 없으면 env/hosts.py."""
    from model.dataset import legit_dhcp_of
    found = legit_dhcp_of(run_dir)
    if found:
        return found
    try:
        from env.hosts import by_role
        return {h.mac for h in by_role("dhcp_server")}
    except Exception:
        return set()


def wait_run_dir(runs_dir: Path, since: float, stop) -> Path | None:
    """since 이후에 생긴 가장 새 실험 폴더 (live.py --auto 와 같은 기준)."""
    shown = False
    while not stop():
        cands = [d for d in runs_dir.glob("*/") if d.stat().st_mtime >= since - 2]
        if cands:
            return max(cands, key=lambda d: d.name)
        if not shown:
            print(f"[ai-live] {runs_dir} 에 새 실험 폴더를 기다리는 중 …", flush=True)
            shown = True
        time.sleep(0.2)
    return None


class LiveAi:
    def __init__(self, run_dir: Path, det: AiDetector, inbox: Path | None = None,
                 actions: Path | None = None, since: float | None = None,
                 replay: bool = False):
        self.run_dir, self.det, self.replay = run_dir, det, replay
        self.out = open(run_dir / "alerts_ai.jsonl", "w", encoding="utf-8")
        self.inbox = None
        if inbox is not None:
            inbox.parent.mkdir(parents=True, exist_ok=True)
            self.inbox = open(inbox, "a", encoding="utf-8")
        self.blocked = None
        if actions is not None:
            from capture.blocked import BlockState
            self.blocked = BlockState(actions, since=since)
        self.sup_out = None
        self.emitted: set[tuple] = set()
        self.records = self.alerts = self.suppressed = 0
        self.decision_ms: list[float] = []
        self.alert_delay_ms: list[float] = []
        self.feature_lag_ms: list[float] = []
        self.explain_ms: list[float] = []

    def feed(self, rec: dict) -> dict | None:
        if rec.get("type") != "feat_host":
            return None
        self.records += 1
        lag = (rec.get("extra") or {}).get("lag_ms")
        if lag is not None:
            self.feature_lag_ms.append(float(lag))
        alert, ms = self.det.judge(rec)
        self.decision_ms.append(ms)
        if alert is None:
            return None
        if self.replay:
            alert["ts"] = rec["ts"]        # 재생: 경보 시각 = 근거 창의 시각 (data-format 1장)
        else:
            self.alert_delay_ms.append((alert["ts"] - rec["ts"]) * 1000)
        alert["evidence"]["decision_ms"] = round(ms, 3)
        if "explain_ms" in alert["evidence"]:
            self.explain_ms.append(alert["evidence"]["explain_ms"])
        atk = alert.get("attacker") or {}
        key = (atk.get("mac") or atk.get("port"), alert["attack"])
        to_sdn = True
        if self.blocked is not None:
            self.blocked.poll()
            why = self.blocked.why_suppressed(alert, alert["ts"])
            if why and key in self.emitted:
                if self.sup_out is None:
                    self.sup_out = open(self.run_dir / "alerts_ai_suppressed.jsonl", "a",
                                        encoding="utf-8")
                write(self.sup_out, {**alert, "evidence": {**alert["evidence"],
                                                           "suppressed_by": why}})
                self.suppressed += 1
                return None
            if why:
                alert["evidence"]["already_blocked"] = why
                to_sdn = False
        self.emitted.add(key)
        write(self.out, alert)
        if self.inbox is not None and to_sdn:
            write(self.inbox, alert)
        self.alerts += 1
        if not self.replay:
            print(f"[ai-live] 🚨 {alert['attack']}: {alert['summary']} "
                  f"(판정 {ms:.1f}ms, 창 끝 후 {self.alert_delay_ms[-1]:.0f}ms)", flush=True)
        return alert

    def timing(self) -> dict:
        return {"mode": "replay" if self.replay else "live",
                "records": self.records, "alerts": self.alerts,
                "suppressed": self.suppressed,
                "threshold": self.det.threshold,
                "thresholds_per_attack": self.det.thresholds,
                "decision_ms": stats(self.decision_ms),
                "explain_ms": stats(self.explain_ms),
                "alert_delay_ms": stats(self.alert_delay_ms),
                "feature_lag_ms": stats(self.feature_lag_ms)}

    def close(self) -> dict:
        paths = [Path(self.out.name), self.run_dir / "ai_timing.json"]
        self.out.close()
        for fh in (self.inbox, self.sup_out):
            if fh is not None:
                fh.close()
                paths.append(Path(fh.name))
        t = self.timing()
        paths[1].write_text(json.dumps(t, ensure_ascii=False, indent=2), encoding="utf-8")
        give_back_to_user(paths)
        return t


def give_back_to_user(paths: list[Path]) -> None:
    """sudo로 실행했으면 만든 파일을 원래 사용자 소유로 (capture/live.py 와 같은 방식)."""
    import os
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not uid or not hasattr(os, "chown"):
        return
    for p in paths:
        try:
            os.chown(p, int(uid), int(gid or uid))
        except OSError:
            pass


def summary_line(t: dict) -> str:
    d, a = t["decision_ms"], t["alert_delay_ms"]
    txt = (f"판정 {t['records']}회, 경보 {t['alerts']}개"
           + (f" (억제 {t['suppressed']}개)" if t["suppressed"] else ""))
    if d["n"]:
        txt += f" | 판정 1회: 중앙값 {d['median']:.2f}ms, 95% {d['p95']:.2f}ms, 최대 {d['max']:.2f}ms"
    if a["n"]:
        txt += f" | 창 끝→경보: 중앙값 {a['median']:.0f}ms, 최대 {a['max']:.0f}ms"
    return txt


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="실시간 AI 추론 (P3)")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--auto", action="store_true", help="시작 뒤 생긴 가장 새 실험 폴더를 따라감")
    g.add_argument("--run-dir", help="따라갈 실험 폴더")
    p.add_argument("--runs-dir", default=str(ROOT / "data" / "runs"))
    p.add_argument("--replay", action="store_true", help="다 쓰인 특징을 처음부터 판정하고 끝냄")
    p.add_argument("--model", default=str(ROOT / "model" / "rf.joblib"))
    p.add_argument("--threshold", type=float, default=None)
    p.add_argument("--thresholds", default=None,
                   help="공격 종류별 임계치 JSON (model/tune.py 출력, 14주차)")
    p.add_argument("--inbox", default=None)
    p.add_argument("--actions", default=None)
    p.add_argument("--no-suppress", action="store_true")
    p.add_argument("--iface", default="mon0")
    p.add_argument("--idle-timeout", type=float, default=None)
    a = p.parse_args()
    if a.replay and a.auto:
        p.error("--replay 는 --run-dir 와 함께 쓰세요")
    if not Path(a.model).exists():
        sys.exit(f"모델 파일 없음: {a.model} (python3 model/train.py --all 로 만드세요)")

    stopped = False

    def on_sig(*_):
        nonlocal stopped
        stopped = True
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, on_sig)

    started = time.time()
    if a.auto:
        run_dir = wait_run_dir(Path(a.runs_dir), started, lambda: stopped)
        if run_dir is None:
            return 1
    else:
        run_dir = Path(a.run_dir)
        if not run_dir.is_dir():
            sys.exit(f"실험 폴더 없음: {run_dir}")

    actions = a.actions or (str(Path(a.inbox).parent / "actions.jsonl") if a.inbox else None)
    if a.no_suppress or a.replay:
        actions = None
    default, per = load_thresholds(a.thresholds)
    a.threshold = a.threshold if a.threshold is not None else (default if default is not None else 0.5)
    det = AiDetector(Path(a.model), a.threshold, known_hosts(run_dir), single_thread=True,
                     thresholds=per)
    det.reset(det.known, legit_dhcp_hosts(run_dir))
    det.warm_up()    # 모델·SHAP 계산기 미리 준비 (첫 판정·첫 경보가 튀지 않게)
    live = LiveAi(run_dir, det, Path(a.inbox) if a.inbox else None,
                  Path(actions) if actions else None, since=started, replay=a.replay)
    print(f"[ai-live] {'재생' if a.replay else '실시간'} 판정 시작: {run_dir} "
          f"(모델 {Path(a.model).name}, 임계치 {a.threshold})", flush=True)

    iface = Path(f"/sys/class/net/{a.iface}")
    seen_iface = iface.exists()

    def should_stop() -> bool:
        nonlocal seen_iface
        if stopped:
            return True
        if a.replay:
            return False
        if iface.exists():
            seen_iface = True
            return False
        return seen_iface                  # 있다가 사라짐 = 실험 끝

    idle = a.idle_timeout if a.idle_timeout is not None else (1.0 if a.replay else 30.0)
    files = [run_dir / "features_1s.jsonl", run_dir / "features_5s.jsonl"]
    try:
        for rec in follow_many(files, from_start=True, idle_timeout=idle, stop=should_stop):
            live.feed(rec)
    finally:
        t = live.close()
    print(f"[ai-live] 끝: {summary_line(t)} → {run_dir / 'ai_timing.json'}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
