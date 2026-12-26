#!/usr/bin/env python3
"""차단을 끈 실험과 켠 실험의 피해를 비교한다.

    python3 eval/impact.py data/runs/<실험> ... [--out 표.md]

실험은 eval/run_impact.sh가 만든다. 모든 값은 실험 폴더 기록에서 다시 센다.

  - 가로챈 패킷: 피해자(h1)가 다른 곳으로 보냈지만 공격자 MAC 앞으로 간 IPv4 패킷 (capture.pcap)
  - 웹 접속: 공격 시간 동안 h1, h2가 게이트웨이 웹 서버에 접속한 성공률과 응답 시간 (impact.ndjson)
  - 새 기기: 공격 중 접속한 새 기기가 주소를 받은 비율, 가짜 게이트웨이를 받은 비율 (impact.ndjson)
"""
from __future__ import annotations

import argparse
import json
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.pcapio import read_pcap  # noqa: E402

GATEWAY = "10.0.0.254"


def jl(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


def intercepted(pcap: Path, victim: str, attacker: str, attacker_ip: str, since: float) -> tuple[int, int]:
    """(공격자 MAC 앞으로 간 피해자 패킷, 피해자가 보낸 유니캐스트 IPv4 전체). 공격 시작 뒤만 센다."""
    v, a = (bytes.fromhex(m.replace(":", "")) for m in (victim, attacker))
    aip = bytes(int(x) for x in attacker_ip.split("."))
    took = total = 0
    seen: set[tuple[float, bytes]] = set()
    for ts, f in read_pcap(pcap):
        if ts < since or f[6:12] != v or f[12:14] != b"\x08\x00" or f[0] & 1:
            continue
        key = (round(ts, 3), f[:14] + f[18:20] + f[30:38])     # 미러가 같은 패킷을 두 번 줄 수 있다
        if key in seen:
            continue
        seen.add(key)
        total += 1
        took += f[:6] == a and f[30:34] != aip
    return took, total


def measure(run: Path) -> dict | None:
    labels, probes = jl(run / "labels.jsonl"), jl(run / "impact.ndjson")
    meta_p = run / "meta.json"
    if not labels or not probes or not meta_p.exists():
        return None
    meta = json.loads(meta_p.read_text(encoding="utf-8"))
    lab = labels[0]
    s, e, atk = lab["start_ts"], lab["end_ts"], lab["attacker"]
    h1 = next(h for h in meta["hosts"] if h["name"] == "h1")
    web = [p for p in probes if p["probe"] == "web" and s <= p["ts"] <= e]
    before = [p for p in probes if p["probe"] == "web" and p["ts"] < s]
    joins = [p for p in probes if p["probe"] == "join"]
    out = {"scenario": meta["scenario"], "run": run.name,
           "enforce": "enforce=0" not in (meta.get("notes") or ""),
           "web_ok": sum(p["ok"] for p in web), "web_n": len(web),
           "h1_ok": sum(p["ok"] for p in web if p["host"] == "h1"),
           "h1_n": sum(p["host"] == "h1" for p in web),
           "ms": [p["ms"] for p in web if p["ok"]], "ms_before": [p["ms"] for p in before if p["ok"]],
           "join_ok": sum(p["ok"] for p in joins), "join_n": len(joins),
           "join_fake": sum(p["ok"] and p["router"] != GATEWAY for p in joins),
           "blocked": any(a.get("action") in ("block", "pre_drop") and a.get("ok")
                          for a in jl(run / "actions.jsonl"))}
    pcap = run / "capture.pcap"
    out["took"], out["sent"] = (intercepted(pcap, h1["mac"], atk["mac"], atk["ip"], s)
                                if pcap.exists() else (None, None))
    return out


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.0f}% ({a}/{b})" if b else "—"


def rng(v: list[float], nd: int = 0) -> str:
    return f"{st.median(v):.{nd}f} ({min(v):.{nd}f}–{max(v):.{nd}f})" if v else "—"


def p95(v: list[float]) -> float:
    return sorted(v)[int(0.95 * (len(v) - 1))]


def table(rows: list[dict]) -> str:
    groups = defaultdict(list)
    for r in rows:
        groups[r["scenario"], r["enforce"]].append(r)
    out = ["| 공격 | 차단 | 실행 | 가로챈 패킷 (회당) | h1 웹 접속 성공 | 전체 웹 접속 성공 | 응답 시간 중앙값 / 95% (ms) | 새 기기 주소 받음 | 가짜 게이트웨이 받음 |",
           "|---|---|---:|---:|---:|---:|---:|---:|---:|"]
    for (name, on), g in sorted(groups.items(), key=lambda x: (x[0][0], x[0][1])):
        s = lambda k: sum(r[k] for r in g)      # noqa: E731
        ms = [m for r in g for m in r["ms"]]
        took = [r["took"] for r in g if r["took"] is not None]
        out.append(f"| {name} | {'켬' if on else '끔'} | {len(g)} | {rng(took)} | {pct(s('h1_ok'), s('h1_n'))} | "
                   f"{pct(s('web_ok'), s('web_n'))} | " + (f"{st.median(ms):.1f} / {p95(ms):.1f}" if ms else "—")
                   + f" | {pct(s('join_ok'), s('join_n'))} | {pct(s('join_fake'), s('join_n'))} |")
    return "\n".join(out)


def main() -> None:
    p = argparse.ArgumentParser(description="차단 켬/끔 피해 비교")
    p.add_argument("runs", nargs="+", type=Path)
    p.add_argument("--out", type=Path)
    p.add_argument("--json", action="store_true", help="실행별 값도 출력")
    a = p.parse_args()
    rows = [r for r in map(measure, a.runs) if r]
    if not rows:
        sys.exit("impact.ndjson이 있는 실험이 없습니다")
    bad = [r["run"] for r in rows if r["enforce"] != r["blocked"]]
    text = table(rows) + (f"\n\n차단 설정과 기록이 다른 실행: {', '.join(bad)}" if bad else "") + "\n"
    if a.json:
        for r in rows:
            print({k: v for k, v in r.items() if k not in ("ms", "ms_before")})
    print(text)
    if a.out:
        a.out.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
