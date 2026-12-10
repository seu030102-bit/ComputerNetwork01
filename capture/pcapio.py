"""아주 작은 pcap 읽기/쓰기 (표준 라이브러리만, P2).

경보 앞뒤 패킷 잘라내기(clip.py)처럼 패킷을 해석할 필요 없이 바이트만 옮길 때 씁니다.
scapy보다 수십 배 빠르고 Windows에서도 돕니다. 형식은 libpcap 기본(마이크로초, 이더넷).
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import BinaryIO, Iterator

LINKTYPE_ETHERNET = 1
_MAGIC_US, _MAGIC_NS = 0xA1B2C3D4, 0xA1B23C4D


def write_header(fh: BinaryIO, snaplen: int = 262144, linktype: int = LINKTYPE_ETHERNET) -> None:
    fh.write(struct.pack("<IHHiIII", _MAGIC_US, 2, 4, 0, 0, snaplen, linktype))


def write_packet(fh: BinaryIO, ts: float, data: bytes, orig_len: int | None = None) -> None:
    sec = int(ts)
    usec = int(round((ts - sec) * 1_000_000))
    if usec >= 1_000_000:
        sec, usec = sec + 1, usec - 1_000_000
    fh.write(struct.pack("<IIII", sec, usec, len(data), orig_len or len(data)))
    fh.write(data)


def write_pcap(path: Path, packets, linktype: int = LINKTYPE_ETHERNET) -> int:
    """packets: (ts, bytes) 목록 → pcap 파일. 쓴 패킷 수."""
    n = 0
    with open(path, "wb") as fh:
        write_header(fh, linktype=linktype)
        for ts, data in packets:
            write_packet(fh, ts, data)
            n += 1
    return n


def read_pcap(path: Path) -> Iterator[tuple[float, bytes]]:
    """pcap → (ts, bytes). pcapng는 지원 안 함(tcpdump -w 기본 출력은 pcap)."""
    with open(path, "rb") as fh:
        hdr = fh.read(24)
        if len(hdr) < 24:
            return
        magic_le = struct.unpack("<I", hdr[:4])[0]
        magic_be = struct.unpack(">I", hdr[:4])[0]
        if magic_le in (_MAGIC_US, _MAGIC_NS):
            end, magic = "<", magic_le
        elif magic_be in (_MAGIC_US, _MAGIC_NS):
            end, magic = ">", magic_be
        else:
            raise ValueError(f"pcap 형식이 아님(pcapng?): {path}")
        div = 1_000_000_000 if magic == _MAGIC_NS else 1_000_000
        rec = struct.Struct(end + "IIII")
        while True:
            h = fh.read(16)
            if len(h) < 16:
                return
            sec, frac, incl, _orig = rec.unpack(h)
            data = fh.read(incl)
            if len(data) < incl:
                return
            # 정수끼리 한 번만 나눔 → scapy(pkt.time, Decimal)와 똑같은 float
            yield (sec * div + frac) / div, data
