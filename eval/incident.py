#!/usr/bin/env python3
"""사건 보고서: 실험 폴더의 기록만으로 관리자용 요약 문서를 만든다 (Markdown).

    python3 eval/incident.py data/runs/<실험> [--out 보고서.md]

실제 망에서는 정답(labels.jsonl)이 없으므로 여기서도 읽지 않는다. 경보, 차단, 알 수 없는 이상 기록과
피해 측정(impact.ndjson, 있을 때)만 쓴다. 대시보드의 "사건 보고서 내려받기"도 같은 함수를 쓴다.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dashboard.load import _load, clock, load_actions, load_alerts, load_meta  # noqa: E402

KO = {"arp_spoof": "ARP 스푸핑", "mac_flood": "MAC 플러딩", "dhcp_starve": "DHCP 고갈",
      "dhcp_rogue": "가짜 DHCP 서버", "port_scan": "포트 스캔", "syn_flood": "SYN 플러드",
      "dns_spoof": "DNS 스푸핑", "http_flood": "HTTP 플러드"}
DETECTOR = {"rule": "규칙", "ai": "AI", "llm": "LLM", "hybrid": "혼합"}
# (무엇을 노린 공격인가, 관리자가 이어서 할 일)
ADVICE = {
    "arp_spoof": ("다른 기기의 통신을 가로채거나 끊으려는 공격",
                  "피해 기기의 ARP 표에서 게이트웨이 MAC이 맞는지 확인하고, 틀리면 지운다."),
    "mac_flood": ("스위치의 MAC 표를 넘치게 해 통신을 엿보려는 공격",
                  "해당 포트에 연결된 기기를 확인하고, 포트당 MAC 수 제한을 검토한다."),
    "dhcp_starve": ("주소를 모두 차지해 새 기기가 접속하지 못하게 하는 공격",
                    "DHCP 서버의 남은 주소를 확인하고, 모르는 기기의 임대를 회수한다."),
    "dhcp_rogue": ("가짜 게이트웨이와 DNS를 알려 통신을 가로채려는 공격",
                   "공격 시각에 주소를 받은 기기의 게이트웨이와 DNS를 확인하고, 주소를 다시 받게 한다."),
    "port_scan": ("공격할 서비스를 찾는 사전 조사",
                  "조사당한 기기에서 쓰지 않는 서비스를 끄고, 이어지는 접속 시도를 지켜본다."),
    "syn_flood": ("연결 요청을 쏟아부어 서비스를 멈추게 하는 공격",
                  "대상 서버가 정상 응답하는지 확인하고, SYN 쿠키 설정을 검토한다."),
    "dns_spoof": ("가짜 DNS 응답으로 다른 사이트에 접속시키려는 공격",
                  "피해 기기의 DNS 캐시를 비우고, 공격 시각에 접속한 주소를 확인한다."),
    "http_flood": ("웹 요청을 쏟아부어 서비스를 느리게 하는 공격",
                   "웹 서버의 응답 시간을 확인하고, 접속 수 제한을 검토한다."),
}
GAP = 60.0      # 같은 대상의 경보가 이보다 뜸하면 다른 사건으로 본다


def spot(e: dict | None) -> tuple:
    e = e or {}
    return e.get("sw"), e.get("port")


def where(e: dict | None) -> str:
    e = e or {}
    who = e.get("mac") or "특정하지 못한 기기"
    return who + (f" (IP {e['ip']})" if e.get("ip") else "") + (
        f", {e.get('sw') or '스위치'} 포트 {e['port']}" if e.get("port") is not None else "")


def incidents(alerts: list[dict], actions: list[dict]) -> list[dict]:
    """같은 기기(또는 포트)에서 이어진 경보와 조치를 사건 하나로 묶는다."""
    by_alert: dict[str, dict] = {}
    for a in sorted(actions, key=lambda a: a["ts"]):
        if a.get("alert_id") and a.get("target"):
            by_alert.setdefault(a["alert_id"], a["target"])
    attack_of = {a["alert_id"]: a["attack"] for a in alerts}
    out: list[dict] = []
    events = [("alert", a, dict(a.get("attacker") or {})) for a in alerts]
    events += [("action", a, dict(a.get("target") or {})) for a in actions]
    for kind, rec, who in sorted(events, key=lambda e: e[1]["ts"]):
        if rec.get("action") == "pre_drop":
            who["ip"] = None                    # 이 기록의 IP는 공격자의 것이 아니라 사칭한 주소다
        if kind == "alert" and not who.get("mac"):
            # 가짜 MAC을 쓴 공격은 기기를 알 수 없다. 컨트롤러가 찾아 막은 포트를 쓴다
            who = {**who, **{k: v for k, v in (by_alert.get(rec["alert_id"]) or {}).items() if v is not None}}
        attack = rec["attack"] if kind == "alert" else attack_of.get(rec.get("alert_id"))
        nowhere = not who.get("mac") and who.get("port") is None
        inc = next((i for i in reversed(out) if rec["ts"] - i["last"] <= GAP and (
            (who.get("mac") and who["mac"] == i["who"].get("mac"))
            or (who.get("port") is not None and spot(who) == spot(i["who"]))
            or (nowhere and attack in i["kinds"]))), None)       # 막은 뒤에도 이어지는 같은 공격
        if inc is None:
            inc = {"who": who, "kinds": [], "alerts": [], "actions": [], "last": rec["ts"]}
            out.append(inc)
        inc["who"] = {**who, **{k: v for k, v in inc["who"].items() if v is not None}}
        inc["last"] = rec["ts"]
        if attack and attack not in inc["kinds"]:
            inc["kinds"].append(attack)
        inc["alerts" if kind == "alert" else "actions"].append(rec)
    return out


def blocked_state(actions: list[dict], who: dict) -> str:
    done = [a for a in actions if a.get("ok")]
    stop = [a for a in done if a["action"] == "block"]
    pre = [a for a in done if a["action"] == "pre_drop"]
    if not actions and not who.get("mac") and who.get("port") is None:
        return "막지 않음 (공격한 곳을 확정하지 못함. 정상 기기의 동시 접속일 수도 있으니 확인 필요)"
    if not stop:
        return "위조 ARP만 버렸고 기기는 막지 않음" if pre else "**막지 못함. 직접 조치 필요**"
    if any(a["action"] == "unblock" and a["ts"] > stop[-1]["ts"] for a in done):
        return "막았다가 해제함"
    exp = stop[-1].get("expires_ts")
    return "막음" + (f" ({clock(exp)}까지)" if exp else "")


ACTION = {"block": "차단", "unblock": "차단 해제", "pre_drop": "위조 ARP 버림"}


def section(n: int, inc: dict) -> list[str]:
    al, ac = inc["alerts"], inc["actions"]
    kinds = inc["kinds"]
    title = ", ".join(KO.get(k, k) for k in kinds) or "위조 ARP"
    first = min([a["feature_ts"] - a["win"] for a in al] + [a["ts"] for a in ac])
    out = [f"## 사건 {n}. {title}", "",
           f"- **공격한 곳:** {where(inc['who'])}",
           f"- **처음 보인 때:** {clock(first)}"]
    if al:
        out.append(f"- **처음 알아챈 때:** {clock(al[0]['ts'])} ({DETECTOR.get(al[0]['detector'], al[0]['detector'])})")
    stop = next((a for a in ac if a["action"] == "block" and a.get("ok")), None)
    if stop:
        out.append(f"- **막은 때:** {clock(stop['ts'])}, 처음 보인 뒤 {stop['ts'] - first:.1f}초")
    out.append(f"- **상태:** {blocked_state(ac, inc["who"])}")
    for k in kinds:
        if k in ADVICE:
            out += [f"- **{KO[k]}:** {ADVICE[k][0]}. {ADVICE[k][1]}"]
    out += ["", "| 시각 | 구분 | 내용 |", "|---|---|---|"]
    rows = [(a["ts"], f"경보 ({DETECTOR.get(a['detector'], a['detector'])})", a["summary"]) for a in al]
    rows += [(a["ts"], ACTION.get(a["action"], a["action"]) + ("" if a.get("ok") else " 실패"), a.get("reason", ""))
             for a in ac]
    for ts, kind, text in sorted(rows)[:30]:
        text = text.replace("|", "/").replace("\n", " ")
        out.append(f"| {clock(ts)} | {kind} | {text} |")
    if len(rows) > 30:
        out.append(f"| | | 그 밖에 {len(rows) - 30}건 |")
    return out + [""]


def damage(run_dir: Path, since: float | None) -> list[str]:
    """정상 기기 쪽에서 잰 피해 (env/traffic/impact_probe.py를 켠 실험만)."""
    p = [x for x in _load(run_dir, "impact.ndjson") if since is None or x["ts"] >= since]
    web, join = ([x for x in p if x["probe"] == k] for k in ("web", "join"))
    if not p:
        return []
    out = ["## 피해", ""]
    if web:
        out.append(f"- 웹 접속 성공 {sum(x['ok'] for x in web)}/{len(web)}회")
    if join:
        out.append(f"- 새 기기 주소 받음 {sum(x['ok'] for x in join)}/{len(join)}대"
                   + "".join(f", 받은 게이트웨이 {r}" for r in sorted({x["router"] for x in join if x.get("router")})))
    return out + [""]


def render(run_dir: Path) -> str:
    alerts, actions = load_alerts(run_dir), sorted(load_actions(run_dir), key=lambda a: a["ts"])
    notices = _load(run_dir, "notices.jsonl")
    inc = incidents(alerts, actions)
    first = min((a["ts"] for a in alerts + actions), default=None)
    out = ["# 사건 보고서", "",
           f"- **대상 기록:** {run_dir.name}",
           f"- **망 구성:** {load_meta(run_dir).get('topology', '기록 없음')}",
           f"- **요약:** 사건 {len(inc)}건, 경보 {len(alerts)}건, "
           f"차단 {sum(a['action'] == 'block' and bool(a.get('ok')) for a in actions)}건, 알 수 없는 이상 {len(notices)}건", ""]
    if not inc and not notices:
        out += ["경보와 차단이 없었습니다.", ""]
    for n, i in enumerate(inc, 1):
        out += section(n, i)
    if notices:
        out += ["## 알 수 없는 이상", "",
                "정상 범위를 벗어났지만 규칙과 AI가 아는 공격이 아니어서 막지 않았습니다. 직접 확인하세요.", "",
                "| 시각 | 내용 |", "|---|---|"]
        out += [f"| {clock(x['ts'])} | {x['summary']} |" for x in notices[:20]] + [""]
    out += damage(run_dir, first)
    out += ["---", "", "자동으로 만든 문서입니다. 공격한 곳은 패킷에 적힌 MAC과 들어온 포트를 근거로 하며, "
            "MAC은 위조될 수 있으므로 실제 기기는 포트로 확인하세요.", ""]
    return "\n".join(out)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="사건 보고서 만들기")
    p.add_argument("run_dir", type=Path)
    p.add_argument("--out", type=Path, help="기본: <실험 폴더>/incident.md")
    a = p.parse_args()
    if not a.run_dir.is_dir():
        sys.exit(f"실험 폴더 없음: {a.run_dir}")
    out = a.out or a.run_dir / "incident.md"
    out.write_text(render(a.run_dir), encoding="utf-8")
    print(f"사건 보고서: {out}")


if __name__ == "__main__":
    main()
