"""대시보드·알림이 쓰는 데이터 로딩 (P5, Streamlit 불필요).

실험 폴더에서 meta / labels / alerts(규칙·AI) / actions 를 읽어
대시보드와 디스코드 알림이 공통으로 쓰는 형태로 정리합니다.
Streamlit에 의존하지 않으므로 그대로 테스트할 수 있습니다.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

ALERT_FILES = ("alerts.jsonl", "alerts_rule.jsonl", "alerts_ai.jsonl", "alerts_llm.jsonl")
ACTION_FILE = "actions.jsonl"
NOTICE_FILE = "notices.jsonl"
LLM_ANALYSIS_FILE = "llm_analysis.jsonl"
_LIVE_THRESHOLD = 60.0  # 최근 N초 내 파일 변경 시 "실험 진행 중"으로 판단


# 실험이 도는 동안 컨트롤러가 쓰는 파일 (run_demo.sh와 같은 값). 끝나면 실험 폴더로 복사된다.
LIVE_ACTIONS = Path(os.environ.get("SDN_ACTIONS", "/tmp/run_demo_sdn_actions.jsonl"))
# 관리자 명령(차단 해제)을 컨트롤러에 전하는 파일
ADMIN_INBOX = Path(os.environ.get("SDN_ADMIN_INBOX", str(ROOT / "data" / "sdn" / "admin.jsonl")))
_RUNNING_SEC = 15.0     # 특징 파일이 이 안에 바뀌었으면 실험이 도는 중


def _read_file(f: Path) -> list:
    """JSONL 읽기. 실험 중에는 마지막 줄이 쓰이는 중일 수 있어, 덜 써진 줄은 건너뛴다."""
    if not f.exists():
        return []
    out = []
    for line in f.read_bytes().split(b"\n"):
        if line.strip():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def _load(run_dir: Path, name: str) -> list:
    return _read_file(run_dir / name)


def is_running(run_dir: Path, now: float | None = None) -> bool:
    """실험이 지금 도는 중인가. meta.json은 실험이 끝날 때 생긴다."""
    f = run_dir / "features_1s.jsonl"
    return (not (run_dir / "meta.json").exists() and f.exists()
            and (now or time.time()) - f.stat().st_mtime < _RUNNING_SEC)


def load_actions(run_dir: Path) -> list:
    """차단 기록. 도는 중인 실험은 컨트롤러가 쓰고 있는 파일에서 바로 읽는다."""
    if not (run_dir / ACTION_FILE).exists() and is_running(run_dir):
        try:        # 컨트롤러 없이 돌리는 실험이면 지난 실험의 기록이 남아 있을 수 있다
            start = time.mktime(time.strptime(run_dir.name[:15], "%Y%m%d-%H%M%S"))
        except ValueError:
            start = 0.0
        return [a for a in _read_file(LIVE_ACTIONS) if a.get("ts", 0) >= start]
    return _load(run_dir, ACTION_FILE)


def blocked_now(actions: list, now: float) -> list[dict]:
    """지금 막혀 있는 대상. 해제됐거나 시간이 지난 것은 뺀다."""
    held: dict[tuple, dict] = {}
    for a in actions:
        tgt = a.get("target") or {}
        mac, port = tgt.get("mac"), tgt.get("port")
        if not a.get("ok"):
            continue
        if a.get("action") == "unblock":
            for k in [k for k in held if (mac and k[1] == mac) or (not mac and k[2] == port)]:
                del held[k]
        elif a.get("action") in ("block", "pre_drop"):
            held[(tgt.get("sw"), mac, port)] = a
    return [a for a in held.values() if not a.get("expires_ts") or a["expires_ts"] > now]


def request_unblock(mac: str | None, port: int | None, inbox: Path | None = None) -> str:
    """컨트롤러에 차단 해제를 요청. 성공하면 빈 문자열, 아니면 이유."""
    inbox = inbox or ADMIN_INBOX
    if not mac and port is None:
        return "해제할 대상이 없습니다."
    if not inbox.exists():
        return "컨트롤러가 돌고 있지 않습니다."
    rec = {"cmd": "unblock", "mac": mac, "port": port, "reason": "대시보드 관리자 해제"}
    try:
        with open(inbox, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except PermissionError:
        return f"{inbox}에 쓸 권한이 없습니다."
    return ""


def clip_rows(run_dir: Path) -> list[dict]:
    """경보 앞뒤 패킷 파일 목록 (run_demo.sh --clip 또는 capture/clip.py). 실험 폴더 밖은 무시."""
    base = run_dir.resolve()
    rows = []
    for r in _load(run_dir, "alert_pcaps/index.jsonl"):
        path = (base / str(r.get("file", ""))).resolve()
        if path.is_file() and base in path.parents:
            rows.append({"alert_id": r.get("alert_id"), "attack": r.get("attack"),
                         "packets": r.get("packets"), "path": path})
    return rows


def traffic_rows(run_dir: Path, last_sec: float = 120.0) -> list[dict]:
    """최근 1초 창마다 호스트가 보낸 패킷 수 합계. 시각은 첫 창부터 잰 초."""
    total: dict[float, int] = {}
    for r in _load(run_dir, "features_1s.jsonl"):
        if r.get("type") == "feat_host":
            total[r["ts"]] = total.get(r["ts"], 0) + int(r.get("pkts") or 0)
    if not total:
        return []
    first, end = min(total), max(total)
    return [{"초": round(ts - first), "패킷/초": n} for ts, n in sorted(total.items())
            if ts > end - last_sec]


def load_meta(run_dir: Path) -> dict:
    f = run_dir / "meta.json"
    if f.exists():
        return json.loads(f.read_text(encoding="utf-8"))
    m = re.fullmatch(r"\d{8}-\d{6}-(.+)", run_dir.name)
    return {"scenario": m[1]} if m else {}


def load_alerts(run_dir: Path) -> list:
    """모든 탐지기의 경보를 시각순으로. 각 경보에 읽기 좋은 필드 보강."""
    alerts = []
    for name in ALERT_FILES:
        alerts += _load(run_dir, name)
    alerts.sort(key=lambda a: a["ts"])
    return alerts


def list_runs(base: Path | None = None) -> list:
    base = base or (ROOT / "data" / "runs")
    return sorted((d for d in base.glob("*/")
                   if (d / "meta.json").exists() or is_running(d)),
                  key=lambda d: d.name, reverse=True)


def summarize(run_dir: Path) -> dict:
    """한 실험의 요약: 경보 수, 탐지기별 집계, 공격 목록."""
    meta = load_meta(run_dir)
    labels = _load(run_dir, "labels.jsonl")
    alerts = load_alerts(run_dir)
    actions = load_actions(run_dir)
    by_det: dict[str, int] = {}
    for a in alerts:
        by_det[a.get("detector", "rule")] = by_det.get(a.get("detector", "rule"), 0) + 1
    return {
        "run_id": run_dir.name,
        "scenario": meta.get("scenario", "-"),
        "attacks": [l["attack"] for l in labels],
        "n_alerts": len(alerts),
        "by_detector": by_det,
        "n_actions": len(actions),
        "hosts": meta.get("hosts", []),
    }


def clock(ts: float) -> str:
    """기록의 유닉스 시각을 사람이 읽는 시:분:초로."""
    return time.strftime("%H:%M:%S", time.localtime(ts)) + f".{int(ts * 10) % 10}"


def alert_rows(run_dir: Path) -> list[dict]:
    """경보를 표에 바로 쓸 수 있는 행(dict)으로 변환."""
    rows = []
    for a in load_alerts(run_dir):
        atk = a.get("attacker") or {}
        rows.append({
            "시각": clock(a["ts"]),
            "탐지기": a.get("detector", "rule"),
            "공격": a["attack"],
            "확신도": a.get("score"),
            "공격자MAC": atk.get("mac") or "-",
            "스위치": atk.get("sw") or "-",
            "포트": atk.get("port"),
            "근거": a.get("summary", ""),
            "규칙/모델": a.get("source", ""),
        })
    return rows


def notice_rows(run_dir: Path) -> list[dict]:
    """규칙·AI가 설명하지 못한 이상 (model/anomaly.py). 경보가 아니므로 경보 수에 넣지 않는다."""
    return [{"시각": clock(n["ts"]), "내용": n["summary"],
             "정상을 벗어난 값": ", ".join(f"{o['feature']} {o['value']:g}/{o['normal_max']:g}" for o in n["over"]),
             "함께 이상한 곳": ", ".join(str(w.get("ip") or w.get("mac") or w.get("port") or "망 전체")
                                   for w in n.get("others", [])) or "-"}
            for n in _load(run_dir, NOTICE_FILE)]


def action_rows(run_dir: Path) -> list[dict]:
    """SDN 차단 기록을 표에 바로 쓸 수 있는 행(dict)으로 변환."""
    rows = []
    for a in load_actions(run_dir):
        tgt = a.get("target") or {}
        rows.append({
            "시각": clock(a["ts"]),
            "조치": a.get("action", "-"),
            "대상MAC": tgt.get("mac") or "-",
            "스위치": tgt.get("sw") or "-",
            "포트": tgt.get("port"),
            "경보ID": a.get("alert_id") or "-",
            "소요(ms)": a.get("install_ms"),
            "결과": "✅" if a.get("ok") else "❌",
            "근거": a.get("reason", ""),
        })
    return rows


def file_sizes(run_dir: Path) -> dict[str, int]:
    """경보·행동 파일의 현재 크기(바이트). 화면 갱신 필요 여부 판단에 씁니다."""
    result: dict[str, int] = {}
    for name in (*ALERT_FILES, ACTION_FILE, NOTICE_FILE):
        f = run_dir / name
        if f.exists():
            result[name] = f.stat().st_size
    if ACTION_FILE not in result and is_running(run_dir) and LIVE_ACTIONS.exists():
        result[ACTION_FILE] = LIVE_ACTIONS.stat().st_size
    return result


def is_live(run_dir: Path, threshold: float = _LIVE_THRESHOLD) -> bool:
    """최근 threshold 초 내에 경보·행동 파일이 변경됐으면 True (실험 진행 중)."""
    cutoff = time.time() - threshold
    for name in (*ALERT_FILES, ACTION_FILE, NOTICE_FILE):
        f = run_dir / name
        if f.exists() and f.stat().st_mtime > cutoff:
            return True
    return False


def load_llm_analysis(run_dir: Path) -> dict:
    """저장된 LLM 분석 결과를 {alert_id: result} 형태로 반환. 없으면 {}."""
    result: dict = {}
    for rec in _load(run_dir, LLM_ANALYSIS_FILE):
        aid = rec.get("alert_id")
        if aid:
            result[aid] = rec
    return result


def save_llm_analysis(run_dir: Path, analysis: dict) -> None:
    """LLM 분석 결과를 alert_id별로 저장(기존 alert_id는 덮어씀)."""
    existing = load_llm_analysis(run_dir)
    existing[analysis["alert_id"]] = analysis
    f = run_dir / LLM_ANALYSIS_FILE
    with open(f, "w", encoding="utf-8") as fh:
        for rec in existing.values():
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
