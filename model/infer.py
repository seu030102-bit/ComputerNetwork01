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
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import make, read, write  # noqa: E402

DEDUP_SEC = 10.0


SPOOFED_MAC_ATTACKS = ("dhcp_starve", "mac_flood")
# 가짜 MAC 공격은 처음 보는 MAC을 계속 만든다. 등록되지 않은 MAC에 이 판정을 내리려면 그 MAC이 최근에 처음 나타났고,
# 최근 NEW_MAC_SEC초 안에 처음 나타난 MAC이 NEW_MAC_MIN개 이상이어야 한다 (실제 LAN의 오래 있던 기기가 주소를 다시 요청한 것, 부록 Q)
NEW_MAC_SEC = 60.0
NEW_MAC_MIN = 3


class AiDetector:
    """feat_host 기록 → AI 경보. 오프라인(infer)·실시간(live_infer)이 같이 씀.

    known: 실험의 진짜 호스트 MAC 집합. 여기에 없는 MAC(플러딩용 가짜 MAC)의 경보는
    공격자를 미지정(mac=null)으로 냅니다. 가짜 MAC을 공격자로 적으면 eval이 '공격자 오지정'
    (FP)으로 세기 때문입니다(규칙 탐지기와 같은 방식). None이면 바꾸지 않습니다.
    """

    def __init__(self, model_path: Path | None, threshold: float = 0.5,
                 known: set[str] | None = None, single_thread: bool = False,
                 thresholds: dict[str, float] | None = None, bundle: dict | None = None):
        if bundle is None:
            import joblib
            bundle = joblib.load(model_path)
        self.clf = bundle["model"]
        self.feats = bundle["features"]
        self.classes = list(bundle["classes"])
        # 15주차 확장 모델: 최근 60초 합 등을 붙이고(log1p로 바꿔) 판정. 옛 모델은 그대로
        from model.dataset import Context, uses_context
        self.transform = bundle.get("transform")
        self.ctx = Context() if uses_context(self.feats) else None
        self.first_seen: dict[str, float] = {}      # 등록되지 않은 MAC → 처음 본 시각
        self.new_times: deque = deque()             # 최근 NEW_MAC_SEC초 안에 처음 본 MAC의 시각
        if single_thread and hasattr(self.clf, "n_jobs"):
            # 한 줄씩 판정할 때는 병렬 작업 분배 비용이 판정보다 커서 1스레드가 빠름
            self.clf.set_params(n_jobs=1)
        self.threshold = threshold
        # 공격 종류별 임계치 (14주차, model/tune.py). 없는 종류는 threshold를 씀
        self.thresholds = dict(thresholds or {})
        self.known = known
        self.last: dict[tuple, float] = {}
        self.seq = 0
        self._explainer = None
        self.explain = True        # 경보마다 SHAP 근거를 붙임 (shap 없으면 자동으로 끔)

    def warm_up(self) -> None:
        """첫 판정·첫 경보가 느리지 않게 모델과 SHAP 계산기를 미리 준비 (실시간용)."""
        x = [0.0] * len(self.feats)
        self.proba([x])
        if self.explain and self.classes:
            self.shap_top(x, self.classes[0])

    def shap_top(self, x: list[float], cls: str, k: int = 4) -> tuple[list[dict], float] | None:
        """이 판정(cls)을 밀어 올린 특징 상위 k개 (TreeSHAP). (근거, 계산 ms) 또는 None."""
        if not self.explain:
            return None
        t0 = time.perf_counter()
        try:
            if self._explainer is None:
                import shap
                self._explainer = shap.TreeExplainer(self.clf)
            import numpy as np
            sv = self._explainer.shap_values(np.array([x], dtype=float))
        except ImportError:
            self.explain = False
            print("[infer] shap 없음 → 경보 근거는 특징값 상위로 대신합니다 (pip install shap)",
                  file=sys.stderr)
            return None
        ci = self.classes.index(cls)
        # shap 버전에 따라 [클래스][행][특징] 리스트 또는 (행, 특징, 클래스) 배열
        vals = sv[ci][0] if isinstance(sv, list) else sv[0, :, ci]
        top = sorted(zip(self.feats, self.shown(x), vals), key=lambda t: -t[2])[:k]
        out = [{"feature": f, "value": float(v), "shap": round(float(s), 4)}
               for f, v, s in top if s > 0]
        return out, (time.perf_counter() - t0) * 1000

    def reset(self, known: set[str] | None = None, legit_dhcp=None) -> None:
        """새 실험을 시작할 때: 중복 제거·최근 60초 기록을 비운다."""
        from model.dataset import Context
        self.known = known
        self.last.clear()
        self.seq = 0
        self.first_seen.clear()
        self.new_times.clear()
        if self.ctx is not None:
            self.ctx = Context(legit_dhcp)

    def vector(self, rec: dict) -> list[float]:
        """기록 한 줄 → 모델 입력. 확장 모델은 기록이 시각순으로 들어와야 한다(최근 60초 합)."""
        from model.dataset import vectorize
        if self.ctx is not None:
            rec = self.ctx.enrich(rec)
        return vectorize(rec, self.feats, self.transform)

    def shown(self, x: list[float]) -> list[float]:
        """경보 근거에 적을 값: log1p로 바꾼 특징은 원래 개수로 되돌린다."""
        import math
        if self.transform != "log1p":
            return x
        from model.dataset import _NO_LOG
        return [v if f in _NO_LOG else round(math.expm1(v), 3) for f, v in zip(self.feats, x)]

    def proba(self, rows: list[list[float]]):
        import numpy as np
        return self.clf.predict_proba(np.array(rows, dtype=float))

    def note_mac(self, rec: dict) -> None:
        """등록되지 않은 MAC이 처음 나타난 시각을 기록 (모든 기록에 대해, 시각순으로)."""
        mac = ((rec.get("host") or {}).get("mac") or "").lower()
        ts = float(rec["ts"])
        if mac and self.known is not None and mac not in self.known and mac not in self.first_seen:
            self.first_seen[mac] = ts
            self.new_times.append(ts)
        while self.new_times and self.new_times[0] < ts - NEW_MAC_SEC:
            self.new_times.popleft()

    def decide(self, rec: dict, pr, x: list[float], alert_ts: float) -> dict | None:
        """확률 한 줄 → 경보(또는 None). 임계치·가짜 MAC·10초 중복 제거를 적용. 기록마다 시각순으로 부른다."""
        if rec.get("type", "feat_host") == "feat_host":
            self.note_mac(rec)
        best, best_p = None, 0.0
        for ci, c in enumerate(self.classes):
            if c != "normal" and pr[ci] > best_p:       # normal을 제외한 최고 확률 공격
                best, best_p = c, float(pr[ci])
        if best is None or best_p < self.thresholds.get(best, self.threshold):
            return None
        host = rec["host"]
        # DHCP 고갈·MAC 플러딩은 가짜 MAC을 대량으로 만드는 공격이다. 등록된 기기가 자기 주소를 한 번
        # 요청한 것(재부팅 등)을 이 두 공격으로 보지 않는다 (실제 사용자 캡처에서 찾은 오탐, 부록 P)
        if (best in SPOOFED_MAC_ATTACKS and self.known is not None
                and (host.get("mac") or "").lower() in self.known):
            return None
        if self.known is not None and host["mac"] not in self.known:
            if best in SPOOFED_MAC_ATTACKS:
                first = self.first_seen.get((host.get("mac") or "").lower(), float("-inf"))
                if first < rec["ts"] - NEW_MAC_SEC or len(self.new_times) < NEW_MAC_MIN:
                    return None
            host = {**host, "mac": None, "ip": None}
        key = (best, host["mac"])
        if self.last.get(key, -1e9) > rec["ts"] - DEDUP_SEC:
            return None
        self.last[key] = rec["ts"]
        self.seq += 1
        evidence = {"proba": round(best_p, 4)}
        why = self.shap_top(x, best)
        if why is not None:
            # data-format 2.4: AI 경보 근거 = 상위 SHAP 특징 (이 공격 확률을 올린 정도)
            evidence.update(method="shap", top_features=why[0], explain_ms=round(why[1], 3))
            reason = ", ".join(f"{t['feature']}={t['value']:g}" for t in why[0][:2])
        else:
            top = sorted(zip(self.feats, self.shown(x)), key=lambda t: -t[1])[:4]
            evidence.update(method="value", top_features=[
                {"feature": f, "value": float(v)} for f, v in top])
            reason = ""
        return make("alert", ts=alert_ts, alert_id=f"ai-{self.seq:06d}",
                    detector="ai", source="rf-v1", attack=best,
                    score=round(best_p, 4), attacker=host, victim=None,
                    feature_ts=rec["ts"], win=rec["win"],
                    summary=f"AI: {host['mac'] or '가짜 MAC'}의 트래픽이 "
                            f"{best}와 유사 ({best_p:.0%})"
                            + (f" — 근거 {reason}" if reason else ""),
                    evidence=evidence)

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


def infer_run(run_dir: Path, det: AiDetector) -> int:
    """실험 하나 → alerts_ai.jsonl. 같은 det를 여러 실험에 다시 쓸 수 있게 상태를 초기화."""
    recs = []
    for w in (1, 5):
        f = run_dir / f"features_{w}s.jsonl"
        if f.exists():
            recs += [r for r in read(f) if r.get("type") == "feat_host"]
    recs.sort(key=lambda r: r["ts"])
    from model.dataset import legit_dhcp_of
    det.reset(known_from_run(run_dir), legit_dhcp_of(run_dir))
    n = 0
    out = run_dir / "alerts_ai.jsonl"
    with open(out, "w", encoding="utf-8") as fh:
        if recs:
            X = [det.vector(r) for r in recs]
            proba = det.proba(X)            # 오프라인은 한 번에 판정(빠름)
            for r, pr, x in zip(recs, proba, X):
                # 캡처 파일 재생: 경보 시각 = 근거 창의 시각 (data-format 1장)
                alert = det.decide(r, pr, x, alert_ts=r["ts"])
                if alert:
                    write(fh, alert)
                    n += 1
    return n


def load_thresholds(path: str | Path | None) -> tuple[float | None, dict[str, float]]:
    """model/tune.py 가 만든 임계치 파일 → (기본 임계치, 공격별 임계치)."""
    if not path:
        return None, {}
    import json
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    return d.get("default"), {k: float(v) for k, v in (d.get("per_attack") or {}).items()}


def infer(run_dir: Path, threshold: float, model_path: Path,
          thresholds: dict[str, float] | None = None) -> None:
    if not any((run_dir / f"features_{w}s.jsonl").exists() for w in (1, 5)):
        sys.exit(f"feat_host 기록 없음: {run_dir}")
    n = infer_run(run_dir, AiDetector(model_path, threshold, thresholds=thresholds))
    extra = f", 공격별 {thresholds}" if thresholds else ""
    print(f"[infer] alerts_ai.jsonl: 경보 {n}개 (임계치 {threshold}{extra})")


def main() -> None:
    p = argparse.ArgumentParser(description="AI 추론 → 경보 (P3)")
    p.add_argument("run_dir")
    p.add_argument("--threshold", type=float, default=None,
                   help="공격 확률이 이 값 이상이면 경보 (기본 0.5, --thresholds 파일의 default가 있으면 그 값)")
    p.add_argument("--thresholds", default=None,
                   help="공격 종류별 임계치 JSON (model/tune.py 출력, 예: model/thresholds.json)")
    p.add_argument("--model", default=str(ROOT / "model" / "rf.joblib"))
    a = p.parse_args()
    default, per = load_thresholds(a.thresholds)
    th = a.threshold if a.threshold is not None else (default if default is not None else 0.5)
    infer(Path(a.run_dir), th, Path(a.model), per)


if __name__ == "__main__":
    main()
