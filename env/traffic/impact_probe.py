"""공격 피해를 피해자 쪽에서 재는 측정기 (차단을 켠 경우와 끈 경우 비교용).

정상 기기가 하는 일만 한다.

  - web : 게이트웨이 웹 서버에 0.5초마다 접속해 성공 여부와 응답 시간을 적는다.
  - join: 새 기기 N대가 DHCP로 주소를 받고, 받은 기본 게이트웨이가 무엇인지 적는다.

env/run.py가 LAB_IMPACT=1일 때 Mininet 호스트 안에서 실행하고, 결과는 실험 폴더의 impact.ndjson에
모인다. 표는 eval/impact.py가 만든다.
"""

from __future__ import annotations

import argparse
import json
import random
import socket
import time

from env.attacks.labguard import require_lab
from env.traffic.dhcp_join import Device, parse


def web(host: str, ip: str, port: int, duration: float, interval: float, timeout: float, emit) -> None:
    end = time.time() + duration
    while time.time() < end:
        t0 = time.time()
        try:
            with socket.create_connection((ip, port), timeout=timeout) as s:
                s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                ok = s.recv(64).startswith(b"HTTP/")
        except OSError:
            ok = False
        took = time.time() - t0
        emit({"probe": "web", "host": host, "ts": t0, "ok": ok, "ms": round(took * 1000, 2)})
        time.sleep(max(0.0, interval - took))


def router_of(data: bytes) -> str | None:
    """DHCP 응답이 알려 준 기본 게이트웨이(option 3)."""
    b = data[14 + (data[14] & 0x0F) * 4 + 8:]
    i = 240
    while i + 1 < len(b) and b[i] != 255:
        if b[i] == 0:
            i += 1
            continue
        if b[i] == 3 and b[i + 1] >= 4:
            return ".".join(str(x) for x in b[i + 2:i + 6])
        i += 2 + b[i + 1]
    return None


def join(host: str, iface: str, devices: int, duration: float, emit) -> None:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    s.bind((iface, 0))
    s.settimeout(0.02)
    t0 = time.time()
    devs = [Device(i, t0 + random.uniform(0, 0.8)) for i in range(devices)]
    by_xid = {d.xid: d for d in devs}
    left = set(by_xid)
    while time.time() < t0 + duration and left:
        now = time.time()
        for d in devs:
            if not d.bound and now >= d.next_at:
                s.send(d.discover(now))
        try:
            raw = s.recv(2048)
        except socket.timeout:
            continue
        got = parse(raw)
        if got is None or got[0] not in left:
            continue
        d = by_xid[got[0]]
        if got[1] == 2:                       # 먼저 온 OFFER를 받아들인다 (보통 기기와 같음)
            s.send(d.request(got[2], got[3]))
        elif got[1] == 5:
            d.bound = True
            left.discard(d.xid)
            emit({"probe": "join", "host": host, "ts": time.time(), "ok": True,
                  "sec": round(time.time() - t0, 2), "tries": d.tries,
                  "ip": ".".join(str(x) for x in got[2]), "router": router_of(raw)})
    for x in left:
        emit({"probe": "join", "host": host, "ts": time.time(), "ok": False,
              "sec": None, "tries": by_xid[x].tries, "ip": None, "router": None})


def main() -> None:
    require_lab()
    p = argparse.ArgumentParser(description="공격 피해 측정 (정상 기기 역할)")
    p.add_argument("mode", choices=["web", "join"])
    p.add_argument("--host", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--iface")
    p.add_argument("--target-ip", default="10.0.0.254")
    p.add_argument("--target-port", type=int, default=8000)
    p.add_argument("--interval", type=float, default=0.5)
    p.add_argument("--timeout", type=float, default=1.0)
    p.add_argument("--devices", type=int, default=3)
    p.add_argument("--duration", type=float, required=True)
    a = p.parse_args()
    with open(a.out, "a", encoding="utf-8") as fh:
        def emit(rec: dict) -> None:
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
        if a.mode == "web":
            web(a.host, a.target_ip, a.target_port, a.duration, a.interval, a.timeout, emit)
        else:
            join(a.host, a.iface or f"{a.host}-eth0", a.devices, a.duration, emit)


if __name__ == "__main__":
    main()
