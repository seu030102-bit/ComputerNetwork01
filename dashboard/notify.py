"""디스코드 웹훅 알림 (P5).

경보 1건을 디스코드 메시지 형식으로 만들고, 웹훅 URL이 있으면 전송합니다.
기본은 미리보기(--send 없으면 전송 안 함).

같은 (공격, 공격자 MAC 또는 포트)의 경보가 --group-window 초(기본 30) 안에 여러 번 오면
메시지 1개로 묶고 "N건, 첫시각~마지막시각"을 붙입니다.
evidence.already_blocked가 참인 경보는 보내지 않습니다(P2 PR #15 억제와 일관).

실제 전송:
    export DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/..."
    python3 dashboard/notify.py data/runs/<run_id> --send

웹훅 URL은 각자 디스코드 서버 설정에서 발급합니다. 저장소에 올리지 마세요.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dashboard.load import load_alerts, load_llm_analysis  # noqa: E402

ENV_URL = "DISCORD_WEBHOOK_URL"


def _group_key(alert: dict) -> tuple:
    atk = alert.get("attacker") or {}
    return (alert.get("attack", ""), atk.get("mac") or atk.get("port"))


def group_alerts(alerts: list[dict], window: float = 30.0) -> list[dict]:
    """같은 (공격, 공격자)를 window 초 안에 묶어 대표 경보 목록으로 반환.

    evidence.already_blocked == True 인 경보는 무조건 제외.
    각 그룹의 첫 경보에 count / first_ts / last_ts 필드를 추가합니다.
    """
    filtered = [a for a in alerts
                if not (a.get("evidence") or {}).get("already_blocked")]
    if not filtered:
        return []
    sorted_alerts = sorted(filtered, key=lambda a: a.get("ts", 0))
    groups: list[dict] = []
    for alert in sorted_alerts:
        key = _group_key(alert)
        ts = alert.get("ts", 0)
        matched = None
        for g in reversed(groups):
            if _group_key(g) == key and ts - g["last_ts"] <= window:
                matched = g
                break
        if matched is not None:
            matched["count"] += 1
            matched["last_ts"] = ts
        else:
            rep = dict(alert)
            rep["count"] = 1
            rep["first_ts"] = ts
            rep["last_ts"] = ts
            groups.append(rep)
    return groups


def format_alert(alert: dict, llm_summary: str | None = None) -> dict:
    """디스코드 임베드 payload로 변환. 묶인 경보면 count·시각 범위를 포함.

    llm_summary: 저장된 LLM 설명 요약(1~2문장). 있으면 description 뒤에 붙인다.
    """
    atk = alert.get("attacker") or {}
    color = {"arp_spoof": 0xE74C3C, "mac_flood": 0xE67E22,
             "dhcp_rogue": 0xF1C40F}.get(alert["attack"], 0x95A5A6)
    count = alert.get("count", 1)
    title_prefix = f"⚠️ [{count}건] " if count > 1 else "⚠️ "
    description = alert.get("summary", "")
    if count > 1:
        import datetime
        def _fmt(ts):
            return datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S")
        description += f"\n{_fmt(alert['first_ts'])}–{_fmt(alert['last_ts'])}"
    if llm_summary:
        # 최대 2문장(마침표 기준)만 붙여 메시지가 길어지지 않게 한다
        sentences = [s.strip() for s in llm_summary.replace("。", ". ").split(". ")
                     if s.strip()]
        short = ". ".join(sentences[:2])
        if short:
            description = f"{description}\n🤖 {short}" if description else f"🤖 {short}"
    fields = [
        {"name": "탐지기", "value": alert.get("detector", "rule"), "inline": True},
        {"name": "확신도", "value": f"{alert.get('score', 0):.0%}", "inline": True},
        {"name": "공격자",
         "value": f"{atk.get('mac') or '미상'} (port {atk.get('port')})", "inline": True},
    ]
    return {
        "username": "LAN 공격 탐지기",
        "embeds": [{
            "title": f"{title_prefix}{alert['attack']} 탐지",
            "description": description,
            "color": color,
            "fields": fields,
            "footer": {"text": f"alert_id={alert.get('alert_id', '-')}"},
        }],
    }


def send(payload: dict, url: str, timeout: float = 5.0) -> int:
    import json
    import urllib.request
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status


def main() -> None:
    import json
    p = argparse.ArgumentParser(description="디스코드 웹훅 알림 (P5)")
    p.add_argument("run_dir")
    p.add_argument("--send", action="store_true", help="실제 전송(기본은 미리보기)")
    p.add_argument("--max", type=int, default=3, help="보낼 경보 최대 개수")
    p.add_argument("--group-window", type=float, default=30.0,
                   help="같은 (공격, 공격자) 경보를 묶는 시간 창(초, 기본 30)")
    a = p.parse_args()

    run_dir = Path(a.run_dir)
    alerts = load_alerts(run_dir)
    if not alerts:
        print("경보가 없습니다.")
        return
    url = os.environ.get(ENV_URL)
    if a.send and not url:
        sys.exit(f"{ENV_URL} 환경변수에 웹훅 URL을 설정하세요.")

    llm_cache = load_llm_analysis(run_dir)
    grouped = group_alerts(alerts, window=a.group_window)
    for alert in grouped[:a.max]:
        aid = alert.get("alert_id")
        llm_sum = (llm_cache.get(aid) or {}).get("summary") if aid else None
        payload = format_alert(alert, llm_summary=llm_sum)
        if a.send:
            status = send(payload, url)
            print(f"전송 {alert.get('alert_id')}: HTTP {status}")
        else:
            print("[미리보기] 전송하지 않음. payload:")
            print(json.dumps(payload, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
