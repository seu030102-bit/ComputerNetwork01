"""정상 기기 여러 대가 한 포트에서 한꺼번에 DHCP 주소를 받는 상황 (오탐 측정용, 공격 아님).

허브·공유기·VM이 달린 포트에 새 기기 N대가 동시에 켜진 경우를 흉내 낸다. 기기마다 진짜 MAC 하나를
쓰고 RFC 2131 순서(DISCOVER → OFFER → REQUEST → ACK)를 끝까지 밟는다. 응답이 없으면 4초, 8초 뒤에
(±1초) 다시 보낸다. DISCOVER만 쏟아내는 고갈 공격(env/attacks/dhcp_exhaust.py)과 비교하려는 것이다.

run.py가 Mininet 호스트 안에서 실행한다. 결과(주소를 받은 기기 수)는 캡처에서 센다(eval/dhcp_join_table.py).
"""

from __future__ import annotations

import argparse
import random
import socket
import struct
import time

from env.attacks.labguard import require_lab

MAGIC = b"\x63\x82\x53\x63"
SERVER_PORT, CLIENT_PORT = 67, 68
BACKOFF = (4.0, 8.0, 16.0)


def checksum(b: bytes) -> int:
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def frame(mac: bytes, xid: int, options: bytes) -> bytes:
    bootp = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, 0, 0x8000,
                        b"", b"", b"", b"", mac, b"", b"") + MAGIC + options + b"\xff"
    bootp = bootp.ljust(300, b"\0")
    udp = struct.pack("!HHHH", CLIENT_PORT, SERVER_PORT, 8 + len(bootp), 0) + bootp
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), random.randrange(65536), 0, 64, 17, 0,
                     bytes(4), b"\xff" * 4)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return b"\xff" * 6 + mac + b"\x08\x00" + ip + udp


def parse(data: bytes):
    """서버 응답이면 (xid, 종류, 제안 주소, 서버 식별자), 아니면 None."""
    if len(data) < 14 + 20 + 8 + 240 or data[12:14] != b"\x08\x00" or data[23] != 17:
        return None
    p = 14 + (data[14] & 0x0F) * 4
    if struct.unpack("!H", data[p:p + 2])[0] != SERVER_PORT:
        return None
    b = data[p + 8:]
    if b[0] != 2 or b[236:240] != MAGIC:
        return None
    kind, server, i = 0, b"", 240
    while i < len(b) and b[i] != 255:
        if b[i] == 0:
            i += 1
            continue
        code, n = b[i], b[i + 1]
        val = b[i + 2:i + 2 + n]
        if code == 53:
            kind = val[0]
        elif code == 54:
            server = val
        i += 2 + n
    return struct.unpack("!I", b[4:8])[0], kind, b[16:20], server


class Device:
    def __init__(self, i: int, start: float):
        # 02:… 는 공격 스크립트가 쓰는 위조 접두사라, 실제 제조사 형식(00:16:3e, Xen VM)으로 둔다
        self.mac = bytes([0x00, 0x16, 0x3E, 0, random.randrange(256), i])
        self.xid = random.getrandbits(32)
        self.next_at, self.tries, self.bound = start, 0, False

    def discover(self, now: float) -> bytes:
        self.next_at = now + BACKOFF[min(self.tries, 2)] + random.uniform(-1, 1)
        self.tries += 1
        return frame(self.mac, self.xid, b"\x35\x01\x01" + b"\x37\x03\x01\x03\x06")

    def request(self, ip: bytes, server: bytes) -> bytes:
        return frame(self.mac, self.xid, b"\x35\x01\x03\x32\x04" + ip + b"\x36\x04" + server)


def run(iface: str, devices: int, spread: float, duration: float) -> int:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    s.bind((iface, 0))
    s.settimeout(0.02)
    t0 = time.time()
    devs = [Device(i, t0 + random.uniform(0, spread)) for i in range(devices)]
    by_xid = {d.xid: d for d in devs}
    while time.time() < t0 + duration:
        now = time.time()
        for d in devs:
            if not d.bound and now >= d.next_at:
                s.send(d.discover(now))
        try:
            got = parse(s.recv(2048))
        except socket.timeout:
            continue
        if got is None or got[0] not in by_xid:
            continue
        d = by_xid[got[0]]
        if got[1] == 2 and not d.bound:       # OFFER
            s.send(d.request(got[2], got[3]))
        elif got[1] == 5:                     # ACK
            d.bound = True
    ok = sum(d.bound for d in devs)
    print(f"dhcp_join 끝: {ok}/{devices}대가 주소를 받음 (iface={iface})")
    return ok


def main() -> None:
    require_lab()
    p = argparse.ArgumentParser(description="정상 기기 동시 DHCP 접속 (오탐 측정용)")
    p.add_argument("--iface", required=True)
    p.add_argument("--devices", type=int, default=3)
    p.add_argument("--spread", type=float, default=0.8, help="기기들이 켜지는 시간 폭(초)")
    p.add_argument("--duration", type=float, default=30.0)
    a = p.parse_args()
    run(a.iface, a.devices, a.spread, a.duration)


if __name__ == "__main__":
    main()
