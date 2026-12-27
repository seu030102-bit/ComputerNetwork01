"""실험 폴더들의 feat_host 기록 → 학습용 (X, y) 데이터셋 (P3).

라벨 붙이는 법: P2의 capture/label.py 규칙을 그대로 씁니다(label_record 호출).
  - 창 = [ts - win, ts]. 이 행에 해당하는 공격 구간과 겹친 비율(overlap)이 0.5 이상이면
    그 공격, 아니면 normal. 분모는 창 길이와 공격 길이 중 짧은 쪽(0.3초 스캔도 라벨됨).
  - 해당 여부: host.mac == 공격자 MAC, 또는 meta에 없는 MAC(가짜 MAC)이고 공격이
    mac_flood / dhcp_starve 인 경우.
  - 0 < overlap < 0.5 인 경계 창은 meta의 ambiguous=1 (train.py가 기본으로 뺌).
그래서 data/dataset/host_*.csv 의 label 열과 같은 결과가 나옵니다.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.label import known_macs, label_record, load_meta, trim_labels  # noqa: E402
from common.records import read  # noqa: E402

# 학습에 쓰는 feat_host 숫자 특징 (신원/시각 제외)
FEATURES = [
    "win", "pkts", "bytes", "arp_req", "arp_rep", "arp_grat",
    "arp_rep_unsolicited", "arp_ip_claims", "arp_ip_conflicts",
    "dhcp_offer", "dhcp_ack", "dhcp_discover", "tcp_syn", "tcp_synack_in",
    "tcp_rst_in", "icmp_unreach_in", "dst_ips", "dst_ports",
    "top_dst_share", "dns_resp",
]

# 15주차 확장 특징 (FEATURES_CTX). 회피 공격을 학습하지 않아도 잡도록 넣은 것:
#   syn_fail      이 창에서 응답(SYN-ACK)을 못 받은 SYN 수. 스캔·플러드는 연결이 맺어지지 않는다
#   ctx_*         같은 호스트·같은 창 길이의 최근 60초 합. 느리게 나눠 보낸 공격도 합치면 커진다
#   legit_dhcp    등록된 DHCP 서버인가. 정상 서버의 응답을 가짜 DHCP 서버로 보지 않게
# 개수 특징은 log(1+x)로 바꿔 학습·판정한다(CTX_TRANSFORM). 결정 트리는 정상의 최댓값과 공격의 최솟값
# 가운데에 기준을 두는데, 로그로 바꾸면 그 가운데가 산술 평균이 아니라 기하 평균이 되어 정상 쪽에 가까워진다.
CONTEXT_SEC = 60.0
CTX_SOURCES = {"ctx_syn": "tcp_syn", "ctx_fail": "syn_fail", "ctx_rst_in": "tcp_rst_in",
               "ctx_discover": "dhcp_discover", "ctx_unsol": "arp_rep_unsolicited",
               "ctx_offer": "dhcp_offer", "ctx_ports": "dst_ports"}
FEATURES_CTX = [*FEATURES, "syn_fail", *CTX_SOURCES, "legit_dhcp"]
FEATURES_CTX_ONLY = ["win", *CTX_SOURCES, "legit_dhcp"]   # 실험용: 최근 60초 합만 보는 모델
CTX_TRANSFORM = "log1p"
_NO_LOG = {"win", "top_dst_share", "legit_dhcp"}


def syn_fail(rec: dict) -> int:
    return max(0, int(rec.get("tcp_syn") or 0) - int(rec.get("tcp_synack_in") or 0))


class Context:
    """feat_host 기록을 시각순으로 받아 확장 특징을 붙인다. 오프라인 학습·판정과 실시간이 같이 쓴다."""

    def __init__(self, legit_dhcp=None, span: float = CONTEXT_SEC):
        from collections import deque
        self.legit = {m.lower() for m in (legit_dhcp or [])}
        self.span = span
        self.hist: dict[tuple, "deque"] = {}
        self._deque = deque

    def enrich(self, rec: dict) -> dict:
        mac = ((rec.get("host") or {}).get("mac") or "").lower()
        key = (mac, rec.get("win"))
        q = self.hist.setdefault(key, self._deque())
        base = {"syn_fail": syn_fail(rec)}
        vals = {k: float(base[s] if s in base else (rec.get(s) or 0)) for k, s in CTX_SOURCES.items()}
        q.append((rec["ts"], vals))
        while q and q[0][0] <= rec["ts"] - self.span:
            q.popleft()
        out = dict(rec)
        out.update(base)
        for k in CTX_SOURCES:
            out[k] = sum(v[k] for _, v in q)
        out["legit_dhcp"] = 1.0 if mac in self.legit else 0.0
        return out


def vectorize(rec: dict, feats: list[str], transform: str | None = None) -> list[float]:
    import math
    x = [float(rec.get(k, 0) or 0) for k in feats]
    if transform == "log1p":
        x = [v if f in _NO_LOG else math.log1p(max(v, 0.0)) for f, v in zip(feats, x)]
    return x


def legit_dhcp_of(run_dir: Path) -> set[str]:
    f = Path(run_dir) / "meta.json"
    if not f.exists():
        return set()
    m = load_meta(run_dir)
    return {x.lower() for x in (m.get("dhcp_servers") or [])}


# 공격 라벨이 붙은 창에 그 공격의 흔적이 하나라도 있는지 보는 특징.
# 공격 구간과 겹치기만 하고 흔적이 없는 창(예: 배경 패킷 3개만 있는 창)은 라벨 잡음이라
# train.py가 기본으로 뺍니다. 라벨 자체는 P2 기준 그대로 둡니다.
EVIDENCE = {
    # ARP 스푸핑의 흔적은 위조 '응답'. 요청(arp_req)은 정상 호스트도 늘 보내므로 넣지 않음
    # (넣었더니 mixed_arp_spoof 공격자의 평범한 ARP 요청 창까지 공격으로 배워, 정상 호스트의
    #  ARP 요청 2~3개짜리 창을 arp_spoof로 오탐함. 13주차 데이터)
    "arp_spoof": ("arp_rep", "arp_grat"),
    "dns_spoof": ("dns_resp",),
    "http_flood": ("http_req",),
    "dhcp_rogue": ("dhcp_offer", "dhcp_ack"),
    "dhcp_starve": ("dhcp_discover",),
    "syn_flood": ("tcp_syn",),
    "port_scan": ("tcp_syn", "dst_ports"),
}


def has_evidence(rec: dict, label: str) -> bool:
    keys = EVIDENCE.get(label)
    return keys is None or any((rec.get(k) or 0) > 0 for k in keys)


def _labels(run_dir: Path) -> list:
    """labels.jsonl. 회피 공격은 capture/label.py와 같이 실제 흔적 구간으로 줄인다."""
    f = run_dir / "labels.jsonl"
    labels = list(read(f)) if f.exists() else []
    f1 = run_dir / "features_1s.jsonl"
    return trim_labels(labels, list(read(f1)) if f1.exists() else [])


def label_info(rec: dict, labels: list, known=frozenset()) -> dict:
    """P2 규칙의 라벨 정보 {label, overlap, ambiguous, evasive, attack_id}."""
    return label_record(rec, labels, set(known))


def label_for(rec: dict, labels: list, known=frozenset()) -> str:
    return label_info(rec, labels, known)["label"]


def run_info(run_dir: Path) -> dict:
    """meta.json에서 시나리오와 출처(lab / kitsune)를 읽습니다."""
    run_dir = Path(run_dir)
    scenario = run_dir.name.split("-", 2)[-1]
    source = "lab"
    if (run_dir / "meta.json").exists():
        m = load_meta(run_dir)
        scenario = m.get("scenario") or scenario
        if "source=kitsune" in (m.get("notes") or ""):
            source = "kitsune"
    return {"scenario": scenario, "source": source}


def rows_from_run(run_dir: Path):
    """(feature_dict, label_info, run_name) 들을 돌려줍니다."""
    labels = _labels(run_dir)
    meta_f = run_dir / "meta.json"
    known = known_macs(load_meta(run_dir)) if meta_f.exists() else set()
    out = []
    for w in (1, 5):
        f = run_dir / f"features_{w}s.jsonl"
        if not f.exists():
            continue
        for rec in read(f):
            if rec.get("type") != "feat_host":
                continue
            out.append((rec, label_info(rec, labels, known), run_dir.name))
    return out


def _attack_tails(run_dir: Path) -> list[tuple[str, float]]:
    """(공격자 MAC, 공격 끝 시각) 목록."""
    out = []
    for lab in _labels(run_dir):
        mac = ((lab.get("attacker") or {}).get("mac") or "").lower()
        if mac:
            out.append((mac, float(lab["end_ts"])))
    return out


def uses_context(feats) -> bool:
    return any(f in feats for f in (*CTX_SOURCES, "syn_fail", "legit_dhcp"))


def build(run_dirs, feats=FEATURES, transform: str | None = None):
    """여러 실험 폴더 → (X, y, meta). X는 리스트(행)×feats 순서.
    확장 특징이 있으면 실험마다 Context로 시각순으로 붙인다(1초·5초 기록은 따로 쌓임)."""
    X, y, meta = [], [], []
    for d in run_dirs:
        d = Path(d)
        info = run_info(d)
        ctx = Context(legit_dhcp_of(d)) if uses_context(feats) else None
        tails = _attack_tails(d) if ctx is not None else []
        for rec, lab, run in rows_from_run(d):
            ambiguous = lab["ambiguous"]
            if ctx is not None:
                rec = ctx.enrich(rec)
                # 공격이 끝난 뒤 60초 안의 공격자 창은 '정상' 라벨이지만 최근 60초 합에 공격이 남아 있다.
                # 정상으로 배우면 "합이 커도 정상"을 배우므로 경계 창처럼 뺀다
                mac = (rec["host"].get("mac") or "").lower()
                if lab["label"] == "normal" and any(m == mac and e < rec["ts"] <= e + ctx.span
                                                    for m, e in tails):
                    ambiguous = True
            X.append(vectorize(rec, feats, transform))
            y.append(lab["label"])
            meta.append({"run": run, "ts": rec["ts"], "mac": rec["host"]["mac"],
                         "win": rec["win"], "ambiguous": ambiguous,
                         "overlap": lab["overlap"],
                         "evidence": has_evidence(rec, lab["label"]), **info})
    return X, y, meta


def all_runs(base: Path | None = None) -> list:
    base = Path(base) if base else ROOT / "data" / "runs"
    return [d for d in sorted(base.glob("*/"))
            if (d / "features_1s.jsonl").exists() or (d / "features_5s.jsonl").exists()]
