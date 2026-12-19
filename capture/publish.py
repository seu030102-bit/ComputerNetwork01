"""개인정보를 뺀 공개용 캡처 데이터셋 만들기 (P2, 14주차).

    python3 capture/publish.py --all                       # data/runs 전부 → data/public/lab-v1/
    python3 capture/publish.py data/runs/<id> ... --out data/public/test
    python3 capture/publish.py --all --tar                 # + lab-v1.tar.gz, SHA256SUMS

pcap에서 바꾸는 것 (패킷 수·길이·시각·헤더는 그대로):
  1. TCP/UDP 페이로드 → 같은 길이의 0 바이트. HTTP 본문(실험 PC의 폴더 목록이 들어 있었음),
     서버·클라이언트 버전 문자열, iperf 제어 JSON 등이 사라짐. 길이를 유지하므로 bytes 특징이 안 바뀜.
     예외: 특징 계산에 필요한 DNS(53/5353)와 DHCP(67/68)는 남김.
  2. DHCP 옵션 중 사람이 정한 이름이 들어가는 것(12 호스트 이름, 15 도메인, 60 vendor class,
     81 FQDN)은 같은 길이의 'x'로 가림.
  3. ICMP echo 데이터 → 0.
  4. 실험망 계획(10.0.0.0/8, 브로드캐스트, 멀티캐스트, 0.0.0.0) 밖의 IPv4 주소가 있으면
     192.0.2.0/24(문서용 주소)로 일관되게 바꿈. 바꾼 개수는 감사 보고서에 남김.
  5. 바뀐 패킷은 IP·TCP·UDP 체크섬을 다시 계산.

텍스트 파일(meta.json, labels.jsonl, capture.log 등)에서는 홈 경로·사용자 이름·PC 이름을 가립니다.

마지막에 공개본 pcap으로 특징을 다시 뽑아 원본 features와 **완전히 같은지** 확인하고,
남은 페이로드에서 읽을 수 있는 문자열을 다시 훑어 AUDIT.md에 적습니다.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import sys
import tarfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.pcapio import read_pcap, write_header, write_packet  # noqa: E402

KEEP_UDP = {53, 5353, 67, 68}
DHCP_SCRUB = {12, 15, 60, 81}
MAGIC = b"\x63\x82\x53\x63"
TEXT_FILES = ("meta.json", "labels.jsonl", "features_1s.jsonl", "features_5s.jsonl",
              "alerts_rule.jsonl", "capture.log")
ALLOWED_NETS = [ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "0.0.0.0/32", "255.255.255.255/32", "224.0.0.0/4")]
PRINTABLE = re.compile(rb"[ -~]{5,}")


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Sanitizer:
    def __init__(self):
        self.ip_map: dict[str, str] = {}
        self.stats = Counter()
        self.strings = Counter()      # 정리 뒤에도 남은 읽을 수 있는 문자열 (DNS·DHCP 안)

    def _map_ip(self, raw: bytes) -> bytes:
        ip = ipaddress.ip_address(raw)
        if any(ip in n for n in ALLOWED_NETS):
            return raw
        key = str(ip)
        if key not in self.ip_map:
            self.ip_map[key] = f"192.0.2.{len(self.ip_map) % 254 + 1}"
        self.stats["ip_mapped"] += 1
        return ipaddress.ip_address(self.ip_map[key]).packed

    def packet(self, data: bytes) -> bytes:
        b = bytearray(data)
        n = len(b)
        if n < 14:
            return data
        etype, off = (b[12] << 8) | b[13], 14
        while etype in (0x8100, 0x88A8) and n >= off + 4:
            etype, off = (b[off + 2] << 8) | b[off + 3], off + 4
        if etype != 0x0800 or n < off + 20:
            return data
        ihl = (b[off] & 0x0F) * 4
        tot = (b[off + 2] << 8) | b[off + 3]
        end = min(n, off + tot) if tot >= ihl else n
        proto = b[off + 9]
        frag = ((b[off + 6] << 8) | b[off + 7]) & 0x1FFF
        changed = False

        for a in (off + 12, off + 16):                   # 출발지·목적지 IP
            new = self._map_ip(bytes(b[a:a + 4]))
            if new != b[a:a + 4]:
                b[a:a + 4] = new
                changed = True

        l4 = off + ihl
        if frag:                                         # 뒤쪽 조각은 전부 페이로드
            if end > l4 and any(b[l4:end]):
                b[l4:end] = bytes(end - l4)
                self.stats["payload_bytes_zeroed"] += end - l4
                changed = True
        elif proto == 6 and end >= l4 + 20:
            doff = (b[l4 + 12] >> 4) * 4
            pl = l4 + doff
            if end > pl and any(b[pl:end]):
                b[pl:end] = bytes(end - pl)
                self.stats["payload_bytes_zeroed"] += end - pl
                self.stats["tcp_payload_pkts"] += 1
                changed = True
        elif proto == 17 and end >= l4 + 8:
            sport = (b[l4] << 8) | b[l4 + 1]
            dport = (b[l4 + 2] << 8) | b[l4 + 3]
            pl = l4 + 8
            if sport in KEEP_UDP or dport in KEEP_UDP:
                if {sport, dport} & {67, 68}:
                    changed |= self._dhcp(b, pl, end)
                    self._scan(bytes(b[pl + 236:end]))     # 옵션 부분
                else:
                    self._dns_name(bytes(b[pl:end]))
            elif end > pl and any(b[pl:end]):
                b[pl:end] = bytes(end - pl)
                self.stats["payload_bytes_zeroed"] += end - pl
                self.stats["udp_payload_pkts"] += 1
                changed = True
        elif proto == 1 and end >= l4 + 8 and b[l4] in (0, 8):   # echo 응답/요청
            if end > l4 + 8 and any(b[l4 + 8:end]):
                b[l4 + 8:end] = bytes(end - l4 - 8)
                self.stats["payload_bytes_zeroed"] += end - l4 - 8
                changed = True

        if changed:
            self.stats["pkts_changed"] += 1
        if n < off + tot:               # 잘린 캡처면 체크섬 계산 불가 → 그대로
            return bytes(b) if changed else data
        # 체크섬: 바꾼 패킷은 물론, 원본도 veth 체크섬 오프로드 때문에 TCP/UDP 체크섬이
        # 비어 있는(틀린) 경우가 많아 TCP/UDP는 전부 다시 계산 → Wireshark 경고 없음
        if changed:
            b[off + 10:off + 12] = b"\0\0"
            b[off + 10:off + 12] = struct.pack("!H", csum(bytes(b[off:off + ihl])))
        if not frag and proto in (6, 17) and end >= l4 + 8:
            pseudo = bytes(b[off + 12:off + 20]) + struct.pack("!BBH", 0, proto, end - l4)
            co = l4 + (16 if proto == 6 else 6)
            if not (proto == 17 and b[co:co + 2] == b"\0\0"):     # UDP 0 = 체크섬 미사용
                b[co:co + 2] = b"\0\0"
                c = csum(pseudo + bytes(b[l4:end]))
                b[co:co + 2] = struct.pack("!H", c if (c or proto == 6) else 0xFFFF)
        elif changed and not frag and proto == 1:
            b[l4 + 2:l4 + 4] = b"\0\0"
            b[l4 + 2:l4 + 4] = struct.pack("!H", csum(bytes(b[l4:end])))
        return bytes(b)

    def _dhcp(self, b: bytearray, pl: int, end: int) -> bool:
        o = pl + 236
        if end < o + 4 or b[o:o + 4] != MAGIC:
            return False
        o += 4
        changed = False
        while o < end:
            tag = b[o]
            if tag == 255:
                break
            if tag == 0:
                o += 1
                continue
            if o + 1 >= end:
                break
            ln = b[o + 1]
            if tag in DHCP_SCRUB and ln:
                b[o + 2:o + 2 + ln] = b"x" * len(b[o + 2:o + 2 + ln])
                self.stats["dhcp_opts_scrubbed"] += 1
                changed = True
            o += 2 + ln
        return changed

    def _scan(self, payload: bytes) -> None:
        for s in PRINTABLE.findall(payload):
            self.strings[s[:60].decode("ascii")] += 1

    def _dns_name(self, msg: bytes) -> None:
        """DNS 질문 이름(길이 붙은 라벨) → 'a.lab.test' 로 기록."""
        if len(msg) < 13 or not (msg[4] << 8 | msg[5]):
            return
        o, labels = 12, []
        while o < len(msg) and msg[o] and len(labels) < 20:
            ln = msg[o]
            if ln & 0xC0:
                break
            labels.append(msg[o + 1:o + 1 + ln].decode("ascii", "replace"))
            o += 1 + ln
        if labels:
            self.strings["DNS " + ".".join(labels)[:60]] += 1


def text_scrubber():
    """홈 경로·사용자 이름·PC 이름 → 자리표시자."""
    names = {getpass.getuser(), os.environ.get("SUDO_USER", ""), socket.gethostname()}
    names = {n for n in names if n and n not in ("root",)}
    pats = [(re.compile(r"/home/[^/\s\"']+"), "/home/USER"),
            (re.compile(r"C:\\\\?Users\\\\?[^\\\s\"']+", re.I), r"C:\\Users\\USER")]
    pats += [(re.compile(rf"\b{re.escape(n)}\b"), "REDACTED") for n in sorted(names, key=len,
                                                                             reverse=True)]

    def scrub(text: str) -> tuple[str, int]:
        hits = 0
        for p, rep in pats:
            text, k = p.subn(rep, text)
            hits += k
        return text, hits
    return scrub


def publish_run(run: Path, out: Path, scrub) -> dict:
    from capture.extract import extract_records
    dst = out / "runs" / run.name
    dst.mkdir(parents=True, exist_ok=True)
    san = Sanitizer()
    pkts = 0
    with open(dst / "capture.pcap", "wb") as fh:
        write_header(fh)
        for ts, data in read_pcap(run / "capture.pcap"):
            write_packet(fh, ts, san.packet(data))
            pkts += 1
    text_hits = 0
    for name in TEXT_FILES:
        src = run / name
        if src.exists():
            t, k = scrub(src.read_text(encoding="utf-8"))
            (dst / name).write_text(t, encoding="utf-8")
            text_hits += k
    # 검증: 공개본 pcap으로 다시 뽑은 특징 == 원본 특징
    meta = json.loads((dst / "meta.json").read_text(encoding="utf-8"))
    out_recs = extract_records(dst / "capture.pcap", meta)
    same = True
    for w, (hosts, segs) in out_recs.items():
        mine = [json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in hosts + segs]
        orig_f = run / f"features_{w}s.jsonl"
        orig = orig_f.read_text(encoding="utf-8").splitlines() if orig_f.exists() else None
        if orig is not None and [json.loads(x) for x in orig] != [json.loads(x) for x in mine]:
            same = False
    return {"run": run.name, "packets": pkts, "stats": dict(san.stats), "ip_map": san.ip_map,
            "strings": san.strings, "text_hits": text_hits, "features_same": same}


def copy_dataset(out: Path, scrub) -> list[str]:
    ds = ROOT / "data" / "dataset"
    done = []
    if ds.exists():
        (out / "dataset").mkdir(parents=True, exist_ok=True)
        for f in sorted(ds.glob("*.csv")) + sorted(ds.glob("*.md")):
            t, _ = scrub(f.read_text(encoding="utf-8"))
            (out / "dataset" / f.name).write_text(t, encoding="utf-8")
            done.append(f.name)
    return done


def write_audit(out: Path, results: list[dict]) -> str:
    L = ["# 공개용 캡처 감사 보고서 (capture/publish.py)", "",
         "| 실험 | 패킷 | 페이로드 0으로 바꾼 패킷 (TCP/UDP) | 0으로 바꾼 바이트 | DHCP 옵션 가림 "
         "| 바꾼 외부 IP | 텍스트 가림 | 특징 재추출 = 원본 |", "|---|---|---|---|---|---|---|---|"]
    strings = Counter()
    for r in results:
        s = r["stats"]
        strings.update(r["strings"])
        L.append(f"| {r['run']} | {r['packets']:,} | {s.get('tcp_payload_pkts', 0):,} / "
                 f"{s.get('udp_payload_pkts', 0):,} | {s.get('payload_bytes_zeroed', 0):,} | "
                 f"{s.get('dhcp_opts_scrubbed', 0)} | {len(r['ip_map'])} | {r['text_hits']} | "
                 f"{'✅' if r['features_same'] else '❌'} |")
    L += ["", "## 남겨 둔 페이로드(DNS·DHCP)에서 읽을 수 있는 문자열", "",
          "특징 계산에 필요해 남긴 부분입니다. 실험용 이름만 있어야 합니다.", ""]
    L += [f"- `{k}` × {v:,}" for k, v in strings.most_common(30)] or ["- 없음"]
    text = "\n".join(L) + "\n"
    (out / "AUDIT.md").write_text(text, encoding="utf-8")
    return text


README = """# LAN 공격 탐지 실험망 공개 데이터셋 ({name})

컴퓨터네트워크 2026-2 팀 프로젝트(파이브 가이즈)의 Mininet 실험망에서 수집한 캡처와 정답 라벨입니다.
실제 사람의 트래픽은 없고, 실험용 가상 호스트 6대(정상 3, 게이트웨이, DHCP 서버, 공격자)만 있습니다.

## 들어 있는 것

| 경로 | 내용 |
|---|---|
| `runs/<run_id>/capture.pcap` | 스위치 미러 포트 캡처 (Wireshark로 열림) |
| `runs/<run_id>/meta.json` | 호스트 MAC·IP·포트, 실험 시작·끝 |
| `runs/<run_id>/labels.jsonl` | 공격 구간 정답 (공격 종류, 시작·끝 시각, 공격자) |
| `runs/<run_id>/features_{{1s,5s}}.jsonl` | 1초·5초 창 특징 (feat_host, feat_seg) |
| `dataset/*.csv` | 창마다 정답을 붙인 표 (학습용) |
| `AUDIT.md` | 개인정보 정리 결과 |

공격: {attacks}. 실험 {n_runs}개, 패킷 {n_pkts:,}개.
형식은 저장소 `docs/data-format.md`, 특징 설명은 `capture/FEATURES.md`를 보세요.

## 개인정보 정리

- TCP/UDP 페이로드는 **같은 길이의 0**으로 바꿨습니다(HTTP 본문, 프로그램 버전 문자열 등 제거).
  헤더·길이·시각은 그대로라 패킷 수·바이트 수 같은 통계는 원본과 같습니다.
- 탐지 특징에 필요한 DNS·DHCP 내용은 남겼습니다(실험용 이름 `*.lab.test`뿐). DHCP 호스트 이름류 옵션은 가렸습니다.
- 텍스트 파일의 홈 경로·사용자 이름·PC 이름은 가렸습니다.
- 이 공개본 pcap으로 특징을 다시 뽑으면 원본 특징과 **완전히 같습니다**(AUDIT.md).
- 페이로드 내용을 보는 탐지(예: 페이로드 시그니처, 딥러닝 바이트 입력)에는 쓸 수 없습니다.
"""


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="개인정보 뺀 공개용 캡처 (P2)")
    p.add_argument("runs", nargs="*")
    p.add_argument("--all", action="store_true", help="data/runs 전부")
    p.add_argument("--out", default=str(ROOT / "data" / "public" / "lab-v1"))
    p.add_argument("--tar", action="store_true", help="<out>.tar.gz 와 SHA256SUMS 만들기")
    a = p.parse_args()
    runs = sorted(d for d in (ROOT / "data" / "runs").iterdir() if d.is_dir()) if a.all \
        else [Path(r) for r in a.runs]
    runs = [r for r in runs if (r / "capture.pcap").exists()]
    if not runs:
        sys.exit("capture.pcap 있는 실험 폴더가 없습니다")
    out = Path(a.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    scrub = text_scrubber()
    results = []
    for run in runs:
        r = publish_run(run, out, scrub)
        results.append(r)
        s = r["stats"]
        print(f"[publish] {run.name}: 패킷 {r['packets']:,}, 페이로드 0 처리 "
              f"{s.get('payload_bytes_zeroed', 0):,}B, 특징 같음 {'✅' if r['features_same'] else '❌'}",
              flush=True)
    copy_dataset(out, scrub)
    print(write_audit(out, results))
    attacks = sorted({json.loads(l)["attack"] for r in runs
                      for l in (r / "labels.jsonl").read_text(encoding="utf-8").splitlines()
                      if l.strip()})
    (out / "README.md").write_text(README.format(
        name=out.name, attacks=", ".join(attacks) + " + 정상", n_runs=len(runs),
        n_pkts=sum(r["packets"] for r in results)), encoding="utf-8")
    sums = []
    for f in sorted(out.rglob("*")):
        if f.is_file():
            sums.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(out).as_posix()}")
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    if a.tar:
        tgz = out.with_suffix(".tar.gz")
        with tarfile.open(tgz, "w:gz") as tf:
            tf.add(out, arcname=out.name)
        print(f"[publish] {tgz} ({tgz.stat().st_size / 1e6:.1f}MB)")
    bad = [r["run"] for r in results if not r["features_same"]]
    if bad:
        print(f"[publish] ❌ 특징이 달라진 실험: {bad}")
        return 1
    print(f"[publish] 완료 → {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
