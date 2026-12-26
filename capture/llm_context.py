"""LLM 입력용 경보 컨텍스트 슬라이스 (P2, 15주차).

경보 한 건 + 그 실험의 특징 기록 → LLM에 보낼 작은 JSON 한 덩어리.
`llm/analyst.py`의 `build_prompt()` 입력(attack·detector·score·win·attacker·evidence)과 같은 필드를 그대로 두고,
`context`만 덧붙인다. 그래서 P3(triage 프롬프트)·P5(분석가)가 형식을 바꾸지 않고 쓸 수 있다.

context
- `series`   : 공격자(또는 구간 공격이면 스위치 포트)의 경보 앞뒤 창. `t`는 경보 근거 창 기준 상대 초.
               공격 종류에 맞는 특징만, 0이 아닌 값만 넣는다.
- `baseline` : 같은 대상의 슬라이스 이전 창 중앙값(평소 수준). 이전 창이 없으면 생략.
- `lan`      : 근거 창 시점의 LAN 요약(활성 호스트 수, 전체 패킷 수, 그 중 공격자 몫).
- `related`  : ±10초 안의 다른 경보(같은 공격자이거나 같은 공격). 탐지기·공격·점수·상대 시각만.
- `blocked`  : 이 경보 전에 이미 같은 대상이 차단되어 있었는지(SDN actions.jsonl 기준).

제한 (docs/llm-format.md §5)
- **용량**: JSON 문자열 기준 `max_chars`(기본 1500자, 약 500 토큰) 이하. 넘으면 related → baseline → lan →
  series 창 수를 차례로 줄이고, 줄인 항목을 `context.trimmed`에 남긴다.
- **개인정보**: 절대 시각·경보 ID·실험 경로·요약문·피해자·`extra`(모델 전용 벡터)·패킷 내용은 넣지 않는다.
  공격자 MAC/IP는 차단 대상 확인에 필요해 그대로 두고, 그 밖의 MAC/IP는 역할 이름
  (`gateway`, `dhcp_server`, `client-1`…)으로 바꾼다. 원본 pcap은 어떤 경우에도 넣지 않는다.

사용:
    python3 -m capture.llm_context data/runs/<run_id> [--alert-id rule-000001 | --all] [--max-chars 1500]
    python3 -m capture.llm_context data/runs/* --stats       # 크기 통계 (문서용)
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.records import read  # noqa: E402

MAX_CHARS = 1500
BEFORE, AFTER = 3, 1           # 근거 창 앞 3개, 뒤 1개
BASELINE_N = 30                # 평소 수준을 볼 이전 창 수
RELATED_SEC = 10.0
RELATED_MAX = 5

# 공격 종류별로 볼 특징. 구간 공격(가짜 MAC을 많이 씀)은 feat_seg(스위치 포트) 기준.
HOST_FIELDS = {
    "arp_spoof": ("pkts", "arp_req", "arp_rep", "arp_grat", "arp_rep_unsolicited", "arp_ip_claims", "arp_ip_conflicts"),
    "dhcp_rogue": ("pkts", "dhcp_offer", "dhcp_ack"),
    "port_scan": ("pkts", "tcp_syn", "dst_ips", "dst_ports", "tcp_rst_in", "icmp_unreach_in", "tcp_synack_in"),
    "syn_flood": ("pkts", "bytes", "tcp_syn", "tcp_synack_in", "dst_ips", "top_dst_share"),
    "dns_spoof": ("pkts", "dns_resp", "dst_ips"),
    "http_flood": ("pkts", "bytes", "http_req", "tcp_syn", "tcp_synack_in", "top_dst_share"),
}
SEG_FIELDS = {
    "mac_flood": ("pkts", "src_macs", "new_src_macs"),
    "dhcp_starve": ("pkts", "dhcp_discover", "dhcp_chaddrs", "dhcp_offer", "dhcp_servers"),
}
DEFAULT_HOST = ("pkts", "bytes", "arp_rep", "dhcp_offer", "tcp_syn", "dst_ips", "dst_ports")

_MAC_RE = re.compile(r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}(?![0-9a-fA-F:])")
_IP_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")


# ── 익명화 ────────────────────────────────────────────────────

class Aliaser:
    """공격자 MAC/IP는 그대로, 나머지는 역할 이름으로. 같은 값은 항상 같은 이름."""

    def __init__(self, attacker: dict, hosts: list[dict]):
        self.keep = {str(v).lower() for v in (attacker.get("mac"), attacker.get("ip")) if v}
        self.names: dict[str, str] = {}
        count: dict[str, int] = {}
        for h in hosts:
            role = h.get("role") or "host"
            if role in ("gateway", "dhcp_server"):
                name = role
            else:
                role = "client" if role == "attacker" else role   # 지목되지 않은 공격자 역할은 드러내지 않음
                count[role] = count.get(role, 0) + 1
                name = f"{role}-{count[role]}"
            for v in (h.get("mac"), h.get("ip")):
                if v and str(v).lower() not in self.keep:
                    self.names.setdefault(str(v).lower(), name)
        self._n = 0

    def _one(self, m: re.Match) -> str:
        v = m.group(0).lower()
        if v in self.keep:
            return m.group(0)
        if v not in self.names:
            self._n += 1
            self.names[v] = f"other-{self._n}"
        return self.names[v]

    def scrub(self, x):
        if isinstance(x, str):
            return _IP_RE.sub(self._one, _MAC_RE.sub(self._one, x))
        if isinstance(x, list):
            return [self.scrub(v) for v in x]
        if isinstance(x, dict):
            return {k: self.scrub(v) for k, v in x.items()}
        return x


def _num(v):
    return round(v, 3) if isinstance(v, float) else v


def _hosts(meta: dict) -> list[dict]:
    if meta.get("hosts"):
        return meta["hosts"]
    try:
        from env.hosts import HOSTS  # noqa: PLC0415
        return [{"role": h.role, "mac": h.mac, "ip": h.ip} for h in HOSTS]
    except Exception:  # noqa: BLE001
        return []


# ── 슬라이스 ──────────────────────────────────────────────────

def _slim(alert: dict) -> dict:
    """llm/analyst.py build_prompt()와 같은 필드."""
    a = alert.get("attacker") or {}
    ev = {k: v for k, v in (alert.get("evidence") or {}).items() if k not in ("suppressed_by",)}
    if isinstance(ev.get("top_features"), list):
        ev["top_features"] = ev["top_features"][:4]
    return {"attack": alert.get("attack"), "detector": alert.get("detector"),
            "score": alert.get("score"), "win": alert.get("win"),
            "attacker": {k: a.get(k) for k in ("mac", "ip", "port")}, "evidence": ev}


def _target(alert: dict):
    """(종류, 키, 필드). 구간 공격이거나 공격자 MAC이 없으면 스위치 포트 기준."""
    atk = alert.get("attack")
    a = alert.get("attacker") or {}
    if atk in SEG_FIELDS or (not a.get("mac") and a.get("port") is not None):
        return "feat_seg", (a.get("sw"), a.get("port")), SEG_FIELDS.get(atk, SEG_FIELDS["mac_flood"])
    return "feat_host", (a.get("mac") or "").lower(), HOST_FIELDS.get(atk, DEFAULT_HOST)


def _key(rec: dict):
    if rec["type"] == "feat_seg":
        return (rec.get("sw"), rec.get("port"))
    return ((rec.get("host") or {}).get("mac") or "").lower()


def _row(rec: dict, fields, t0: float) -> dict:
    row = {"t": round(rec["ts"] - t0, 1)}
    row.update({f: _num(rec[f]) for f in fields if rec.get(f)})
    return row


def build_context(alert: dict, features: list[dict], *, alerts: list[dict] | None = None,
                  actions: list[dict] | None = None, meta: dict | None = None,
                  before: int = BEFORE, after: int = AFTER, max_chars: int = MAX_CHARS) -> dict:
    """경보 한 건의 LLM 입력 dict(_slim + context). 크기는 max_chars 이하로 맞춘다."""
    meta = meta or {}
    win = alert.get("win") or 1
    t0 = alert.get("feature_ts") or alert.get("ts")
    rtype, key, fields = _target(alert)
    mine = sorted((r for r in features if r.get("type") == rtype and r.get("win") == win and _key(r) == key),
                  key=lambda r: r["ts"])
    lo, hi = t0 - (before + 0.5) * win, t0 + (after + 0.5) * win
    series = [_row(r, fields, t0) for r in mine if lo <= r["ts"] <= hi]
    prev = [r for r in mine if r["ts"] < lo][-BASELINE_N:]
    baseline = ({f: _num(statistics.median(r.get(f) or 0 for r in prev)) for f in fields} if prev else None)
    if baseline is not None:
        baseline = {k: v for k, v in baseline.items() if v} or {"pkts": 0}

    at_t0 = [r for r in features if r.get("type") == "feat_host" and r.get("win") == win
             and abs(r["ts"] - t0) < 1e-3]
    lan = None
    if at_t0:
        total = sum(r.get("pkts") or 0 for r in at_t0)
        amac = ((alert.get("attacker") or {}).get("mac") or "").lower()
        own = sum(r.get("pkts") or 0 for r in at_t0 if _key(r) == amac)
        lan = {"active_hosts": len(at_t0), "pkts": total}
        if amac and total:
            lan["attacker_share"] = round(own / total, 2)

    amac = ((alert.get("attacker") or {}).get("mac") or "").lower()
    related = []
    for o in alerts or []:
        if o.get("alert_id") == alert.get("alert_id") or abs(o["ts"] - alert["ts"]) > RELATED_SEC:
            continue
        omac = ((o.get("attacker") or {}).get("mac") or "").lower()
        if (amac and omac == amac) or o.get("attack") == alert.get("attack"):
            related.append({"t": round(o["ts"] - alert["ts"], 1), "detector": o.get("detector"),
                            "attack": o.get("attack"), "score": _num(o.get("score"))})
    related = sorted(related, key=lambda r: abs(r["t"]))[:RELATED_MAX]

    blocked = None
    for act in actions or []:
        tgt = act.get("target") or {}
        if (act.get("ok") and act.get("action") in ("block", "pre_drop") and act.get("ts", 0) <= alert["ts"]
                and ((amac and (tgt.get("mac") or "").lower() == amac)
                     or (not amac and tgt.get("port") == (alert.get("attacker") or {}).get("port")))):
            blocked = {"action": act["action"], "t": round(act["ts"] - alert["ts"], 1)}

    ctx = {"scope": "port" if rtype == "feat_seg" else "host", "series": series}
    if baseline is not None:
        ctx["baseline"] = baseline
    if lan:
        ctx["lan"] = lan
    if related:
        ctx["related"] = related
    if blocked:
        ctx["blocked"] = blocked

    out = Aliaser(alert.get("attacker") or {}, _hosts(meta)).scrub({**_slim(alert), "context": ctx})
    return fit(out, max_chars)


def size(d: dict) -> int:
    return len(json.dumps(d, ensure_ascii=False, separators=(",", ":")))


def fit(d: dict, max_chars: int = MAX_CHARS) -> dict:
    """크기를 max_chars 이하로. 덜 중요한 것부터 뺀다. evidence는 마지막까지 둔다."""
    ctx = d["context"]
    trimmed = []
    for k in ("related", "baseline", "lan"):
        if size(d) <= max_chars:
            break
        if k in ctx:
            del ctx[k]
            trimmed.append(k)
    while size(d) > max_chars and len(ctx["series"]) > 1:   # 근거 창(t=0)에서 먼 창부터
        ctx["series"].remove(max(ctx["series"], key=lambda r: abs(r["t"])))
        if "series" not in trimmed:
            trimmed.append("series")
    if size(d) > max_chars and d.get("evidence"):
        ev = d["evidence"]
        for k in sorted(ev, key=lambda k: len(json.dumps(ev[k], ensure_ascii=False)), reverse=True):
            if size(d) <= max_chars:
                break
            if isinstance(ev[k], (list, dict)):
                del ev[k]
                trimmed.append(f"evidence.{k}")
    if trimmed:
        ctx["trimmed"] = trimmed
    return d


# ── 실험 폴더 ─────────────────────────────────────────────────

class Run:
    """실험 폴더 하나를 한 번만 읽어 두고 경보마다 슬라이스한다."""

    def __init__(self, run_dir: str | Path):
        d = Path(run_dir)
        self.dir = d
        self.meta = json.loads((d / "meta.json").read_text(encoding="utf-8")) if (d / "meta.json").exists() else {}
        self.features = [r for name in ("features_1s.jsonl", "features_5s.jsonl") if (d / name).exists()
                         for r in read(d / name)]
        self.alerts = sorted((r for name in ("alerts.jsonl", "alerts_rule.jsonl", "alerts_ai.jsonl")
                              if (d / name).exists() for r in read(d / name)), key=lambda a: a["ts"])
        self.actions = list(read(d / "actions.jsonl")) if (d / "actions.jsonl").exists() else []

    def context(self, alert: dict, **kw) -> dict:
        return build_context(alert, self.features, alerts=self.alerts, actions=self.actions,
                             meta=self.meta, **kw)


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="LLM 입력용 경보 컨텍스트 슬라이스")
    p.add_argument("run_dirs", nargs="+")
    p.add_argument("--alert-id")
    p.add_argument("--all", action="store_true", help="모든 경보 (기본: 첫 경보)")
    p.add_argument("--max-chars", type=int, default=MAX_CHARS)
    p.add_argument("--stats", action="store_true", help="크기 통계만")
    a = p.parse_args(argv)
    sizes, n_trim, by_attack = [], 0, {}
    for d in a.run_dirs:
        run = Run(d)
        alerts = run.alerts
        if a.alert_id:
            alerts = [x for x in alerts if x.get("alert_id") == a.alert_id]
        elif not (a.all or a.stats):
            alerts = alerts[:1]
        for al in alerts:
            c = run.context(al, max_chars=a.max_chars)
            n = size(c)
            sizes.append(n)
            n_trim += "trimmed" in c["context"]
            by_attack.setdefault(al.get("attack"), []).append(n)
            if not a.stats:
                print(json.dumps(c, ensure_ascii=False))
    if a.stats and sizes:
        print(f"경보 {len(sizes)}건, 크기(자) 평균 {statistics.mean(sizes):.0f} · 중앙 {statistics.median(sizes):.0f} · "
              f"최대 {max(sizes)} (상한 {a.max_chars}), 줄인 경보 {n_trim}건")
        for k, v in sorted(by_attack.items()):
            print(f"  {k:12s} {len(v):4d}건  평균 {statistics.mean(v):5.0f}  최대 {max(v)}")
    elif a.stats:
        print("경보 없음")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
