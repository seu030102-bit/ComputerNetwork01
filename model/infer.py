"""학습된 모델로 경보 생성 (P3 추론).

실험 폴더의 feat_host 기록을 모델에 넣어, 공격으로 예측되면 alerts_ai.jsonl 을
만듭니다. 형식은 규칙 탐지기와 동일(data-format 2.4)이라 eval로 규칙 vs AI 비교 가능.

    python3 model/infer.py data/runs/<run_id>
    python3 model/infer.py data/runs/<run_id> --threshold 0.5

같은 (공격자, 공격)은 10초에 한 번만 경보(규칙과 동일 기준).
실시간 판정은 model/live_infer.py 가 같은 AiDetector 를 씁니다.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import make, read, write  # noqa: E402

DEDUP_SEC = 10.0


class AiDetector:
    """feat_host 기록 → AI 경보. 오프라인(infer)·실시간(live_infer)이 같이 씀.

    known: 실험의 진짜 호스트 MAC 집합. 여기에 없는 MAC(플러딩용 가짜 MAC)의 경보는
    공격자를 미지정(mac=null)으로 냅니다. 가짜 MAC을 공격자로 적으면 eval이 '공격자 오지정'
    (FP)으로 세기 때문입니다(규칙 탐지기와 같은 방식). None이면 바꾸지 않습니다.
    """

    def __init__(self, model_path: Path, threshold: float = 0.5,
                 known: set[str] | None = None, single_thread: bool = False):
        import joblib
        bundle = joblib.load(model_path)
        self.clf = bundle["model"]
        self.feats = bundle["features"]
        self.classes = list(bundle["classes"])
        if single_thread and hasattr(self.clf, "n_jobs"):
            # 한 줄씩 판정할 때는 병렬 작업 분배 비용이 판정보다 커서 1스레드가 빠름
            self.clf.set_params(n_jobs=1)
        self.threshold = threshold
        self.known = known
        self.last: dict[tuple, float] = {}
        self.seq = 0

    def vector(self, rec: dict) -> list[float]:
        return [float(rec.get(k, 0) or 0) for k in self.feats]

    def proba(self, rows: list[list[float]]):
        import numpy as np
        return self.clf.predict_proba(np.array(rows, dtype=float))

    def decide(self, rec: dict, pr, x: list[float], alert_ts: float) -> dict | None:
        """확률 한 줄 → 경보(또는 None). 임계치·가짜 MAC·10초 중복 제거를 적용."""
        best, best_p = None, 0.0
        for ci, c in enumerate(self.classes):
            if c != "normal" and pr[ci] > best_p:       # normal을 제외한 최고 확률 공격
                best, best_p = c, float(pr[ci])
        if best is None or best_p < self.threshold:
            return None
        host = rec["host"]
        if self.known is not None and host["mac"] not in self.known:
            host = {**host, "mac": None, "ip": None}
        key = (best, host["mac"])
        if self.last.get(key, -1e9) > rec["ts"] - DEDUP_SEC:
            return None
        self.last[key] = rec["ts"]
        self.seq += 1
        top = sorted(zip(self.feats, x), key=lambda t: -t[1])[:4]
        return make("alert", ts=alert_ts, alert_id=f"ai-{self.seq:06d}",
                    detector="ai", source="rf-v1", attack=best,
                    score=round(best_p, 4), attacker=host, victim=None,
                    feature_ts=rec["ts"], win=rec["win"],
                    summary=f"AI: {host['mac'] or '가짜 MAC'}의 트래픽이 "
                            f"{best}와 유사 ({best_p:.0%})",
                    evidence={"proba": round(best_p, 4),
                              "top_features": [(k, float(v)) for k, v in top]})

    def judge(self, rec: dict) -> tuple[dict | None, float]:
        """실시간용: 기록 한 줄을 바로 판정. (경보 또는 None, 판정에 걸린 ms)."""
        t0 = time.perf_counter()
        x = self.vector(rec)
        pr = self.proba([x])[0]
        ms = (time.perf_counter() - t0) * 1000
        alert = self.decide(rec, pr, x, alert_ts=time.time())
        return alert, ms


def known_from_run(run_dir: Path) -> set[str] | None:
    if (run_dir / "meta.json").exists():
        from capture.label import known_macs, load_meta
        return known_macs(load_meta(run_dir))
    return None


def infer(run_dir: Path, threshold: float, model_path: Path) -> None:
    recs = []
    for w in (1, 5):
        f = run_dir / f"features_{w}s.jsonl"
        if f.exists():
            recs += [r for r in read(f) if r.get("type") == "feat_host"]
    recs.sort(key=lambda r: r["ts"])
    if not recs:
        sys.exit(f"feat_host 기록 없음: {run_dir}")

    det = AiDetector(model_path, threshold, known_from_run(run_dir))
    X = [det.vector(r) for r in recs]
    proba = det.proba(X)            # 오프라인은 한 번에 판정(빠름)

    n = 0
    out = run_dir / "alerts_ai.jsonl"
    with open(out, "w", encoding="utf-8") as fh:
        for r, pr, x in zip(recs, proba, X):
            # 캡처 파일 재생: 경보 시각 = 근거 창의 시각 (data-format 1장)
            alert = det.decide(r, pr, x, alert_ts=r["ts"])
            if alert:
                write(fh, alert)
                n += 1
    print(f"[infer] {out.name}: 경보 {n}개 (임계치 {threshold})")


def main() -> None:
    p = argparse.ArgumentParser(description="AI 추론 → 경보 (P3)")
    p.add_argument("run_dir")
    p.add_argument("--threshold", type=float, default=0.5)
    p.add_argument("--model", default=str(ROOT / "model" / "rf.joblib"))
    a = p.parse_args()
    infer(Path(a.run_dir), a.threshold, Path(a.model))


if __name__ == "__main__":
    main()
