"""피해 비교(eval/impact.py, env/traffic/impact_probe.py) 단위 시험. Mininet 없이 돈다."""
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.pcapio import write_pcap  # noqa: E402
from env.traffic.impact_probe import router_of  # noqa: E402
from eval.impact import intercepted, measure, table  # noqa: E402

H1, H4, GW = "00:00:00:00:00:01", "00:00:00:00:00:04", "00:00:00:00:00:fe"
T = 1000.0


def ipv4(dst_mac: str, src_mac: str, dst_ip: str, ident: int) -> bytes:
    b = lambda m: bytes.fromhex(m.replace(":", ""))      # noqa: E731
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, ident, 0, 64, 6, 0, bytes([10, 0, 0, 1]),
                     bytes(int(x) for x in dst_ip.split(".")))
    return b(dst_mac) + b(src_mac) + b"\x08\x00" + ip + b"\0" * 20


class Intercepted(unittest.TestCase):
    def count(self, packets):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.pcap"
            write_pcap(p, packets)
            return intercepted(p, H1, H4, "10.0.0.4", T)

    def test_counts_only_victim_traffic_redirected_after_start(self):
        self.assertEqual(self.count([
            (T - 1, ipv4(H4, H1, "10.0.0.254", 1)),       # 공격 전
            (T + 1, ipv4(H4, H1, "10.0.0.254", 2)),       # 가로챔
            (T + 2, ipv4(GW, H1, "10.0.0.254", 3)),       # 정상
            (T + 3, ipv4(H4, H1, "10.0.0.4", 4)),         # 공격자에게 직접 보낸 것
            (T + 4, ipv4(H1, GW, "10.0.0.1", 5)),         # 피해자가 보낸 것이 아님
        ]), (1, 3))

    def test_mirror_duplicate_counted_once(self):
        f = ipv4(H4, H1, "10.0.0.254", 7)
        self.assertEqual(self.count([(T + 1, f), (T + 1.00001, f)]), (1, 1))


class Probe(unittest.TestCase):
    def test_router_option(self):
        boot = b"\0" * 236 + b"\x63\x82\x53\x63" + b"\x35\x01\x05" + b"\x03\x04\x0a\x00\x00\xfe" + b"\xff"
        data = b"\0" * 12 + b"\x08\x00" + b"\x45" + b"\0" * 19 + b"\0" * 8 + boot
        self.assertEqual(router_of(data), "10.0.0.254")
        self.assertIsNone(router_of(data.replace(b"\x03\x04\x0a\x00\x00\xfe", b"")))


class Table(unittest.TestCase):
    def run_dir(self, root: Path, name: str, on: bool) -> Path:
        d = root / name
        d.mkdir()
        (d / "meta.json").write_text(json.dumps({
            "scenario": "dhcp_rogue", "notes": "seed=1" + ("" if on else ", enforce=0"),
            "hosts": [{"name": "h1", "mac": H1}]}), encoding="utf-8")
        w = lambda n, rows: (d / n).write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")  # noqa: E731
        w("labels.jsonl", [{"start_ts": T, "end_ts": T + 20, "attacker": {"mac": H4, "ip": "10.0.0.4"}}])
        w("impact.ndjson", [
            {"probe": "web", "host": "h1", "ts": T - 1, "ok": True, "ms": 1.0},
            {"probe": "web", "host": "h1", "ts": T + 1, "ok": on, "ms": 2.0},
            {"probe": "join", "host": "h3", "ts": T + 6, "ok": True, "router": "10.0.0.254" if on else "10.0.0.4"}])
        w("actions.jsonl", [{"action": "block", "ok": True}] if on else [])
        return d

    def test_on_off_rows(self):
        with tempfile.TemporaryDirectory() as t:
            rows = [measure(self.run_dir(Path(t), "a", False)), measure(self.run_dir(Path(t), "b", True))]
        self.assertEqual([r["enforce"] for r in rows], [False, True])
        self.assertEqual([r["enforce"] == r["blocked"] for r in rows], [True, True])
        self.assertEqual([r["join_fake"] for r in rows], [1, 0])
        self.assertEqual([(r["web_ok"], r["web_n"]) for r in rows], [(0, 1), (1, 1)])   # 공격 전 접속은 뺀다
        self.assertIn("| dhcp_rogue | 끔 | 1 |", table(rows))


if __name__ == "__main__":
    unittest.main()
