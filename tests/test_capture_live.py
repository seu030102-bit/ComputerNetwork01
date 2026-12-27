"""capture/follow.py, capture/features.py, capture/live.py(RuleBridge) 검증.

follow·RuleBridge 테스트는 표준 라이브러리만 씁니다(Windows에서도 실행).
FeatureAggregator 테스트는 scapy가 있을 때만 돕니다(WSL/Ubuntu).
"""

import json
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.follow import follow, follow_many  # noqa: E402
from common.records import endpoint, make, validate  # noqa: E402

try:
    import scapy.all  # noqa: F401
    HAVE_SCAPY = True
except Exception:
    HAVE_SCAPY = False

T = 1763357400.0
ATK = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestFollow(Base):
    def test_reads_existing_lines(self):
        f = self.tmp / "a.jsonl"
        f.write_text('{"n":1}\n{"n":2}\n', encoding="utf-8")
        got = [r["n"] for r in follow(f, idle_timeout=0.2, poll=0.02)]
        self.assertEqual(got, [1, 2])

    def test_partial_line_waits_for_newline(self):
        f = self.tmp / "a.jsonl"
        f.write_text('{"n":1}\n{"n":', encoding="utf-8")

        def finish():
            time.sleep(0.15)
            with open(f, "a", encoding="utf-8") as fh:
                fh.write('2}\n')
        threading.Thread(target=finish).start()
        got = [r["n"] for r in follow(f, idle_timeout=0.4, poll=0.02)]
        self.assertEqual(got, [1, 2])

    def test_waits_for_missing_file(self):
        f = self.tmp / "later.jsonl"

        def create():
            time.sleep(0.1)
            f.write_text('{"n":7}\n', encoding="utf-8")
        threading.Thread(target=create).start()
        self.assertEqual([r["n"] for r in follow(f, idle_timeout=0.4, poll=0.02)], [7])

    def test_truncate_restarts(self):
        f = self.tmp / "a.jsonl"
        f.write_text('{"n":1}\n{"n":2}\n', encoding="utf-8")
        it = follow(f, idle_timeout=0.4, poll=0.02)
        self.assertEqual([next(it)["n"], next(it)["n"]], [1, 2])
        f.write_text('{"n":3}\n', encoding="utf-8")   # 비우고 새로 씀
        self.assertEqual([r["n"] for r in it], [3])

    def test_new_only_and_bad_json(self):
        f = self.tmp / "a.jsonl"
        f.write_text('{"n":1}\n', encoding="utf-8")
        it = follow(f, from_start=False, idle_timeout=0.3, poll=0.02)

        def append():
            time.sleep(0.05)
            with open(f, "a", encoding="utf-8") as fh:
                fh.write('not json\n{"n":2}\n')
        threading.Thread(target=append).start()
        self.assertEqual([r["n"] for r in it], [2])

    def test_many_files_and_stop(self):
        a, b = self.tmp / "a.jsonl", self.tmp / "b.jsonl"
        a.write_text('{"f":"a"}\n', encoding="utf-8")
        b.write_text('{"f":"b"}\n', encoding="utf-8")
        got = [r["f"] for r in follow_many([a, b], poll=0.02, stop=lambda: True)]
        self.assertEqual(sorted(got), ["a", "b"])


class TestRuleBridge(Base):
    def test_alert_written_to_run_and_inbox(self):
        from capture.live import RuleBridge
        inbox = self.tmp / "sdn" / "inbox.jsonl"
        bridge = RuleBridge(self.tmp, inbox)
        feat = make("feat_host", ts=T, win=1, host=ATK, pkts=3, arp_rep=3,
                    arp_ip_claims=1, arp_ip_conflicts=1)
        before = time.time()
        bridge.feed(feat)
        bridge.feed(make("feat_host", ts=T + 1, win=1, host=ATK, pkts=1))  # 정상 → 경보 없음
        bridge.close()
        with open(self.tmp / "alerts_rule.jsonl", encoding="utf-8") as fh:
            alerts = [json.loads(line) for line in fh]
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual((a["attack"], a["attacker"]["mac"]), ("arp_spoof", ATK["mac"]))
        self.assertGreaterEqual(a["ts"], before)          # 실시간: 판정 시각
        self.assertEqual(a["feature_ts"], T)              # 근거 창은 그대로
        self.assertEqual(validate(a), [])
        self.assertEqual(inbox.read_text(encoding="utf-8").count("\n"), 1)


@unittest.skipUnless(HAVE_SCAPY, "scapy 없음 (WSL/Ubuntu에서 실행)")
class TestAggregator(unittest.TestCase):
    def setUp(self):
        from capture.features import FeatureAggregator, hosts_from_env
        self.agg = FeatureAggregator(*hosts_from_env())

    def pkt(self, ts, src, psrc, pdst, op=2, hwsrc=None):
        from scapy.all import ARP, Ether
        p = Ether(src=src, dst="ff:ff:ff:ff:ff:ff") / ARP(op=op, psrc=psrc, pdst=pdst,
                                                          hwsrc=hwsrc or src)
        p.time = ts
        return p

    def test_conflict_and_windows(self):
        gw = "00:00:00:00:00:fe"
        self.agg.add(self.pkt(T, gw, "10.0.0.254", "10.0.0.254"))           # 진짜 gw 학습
        self.agg.add(self.pkt(T + 1.2, ATK["mac"], "10.0.0.254", "10.0.0.1"))  # 사칭
        out = self.agg.flush(T + 1.5)          # 1초 창 [T, T+1] 만 끝남
        hosts1, _ = out[1]
        self.assertEqual([r["host"]["mac"] for r in hosts1], [gw])
        self.assertEqual(out[5], ([], []))     # 5초 창은 아직
        out = self.agg.flush(None)
        atk = [r for r in out[1][0] if r["host"]["mac"] == ATK["mac"]][0]
        self.assertEqual((atk["arp_ip_conflicts"], atk["host"]["port"]), (1, 4))
        five = [r for r in out[5][0] if r["host"]["mac"] == ATK["mac"]][0]
        self.assertEqual((five["ts"], five["arp_rep"]), (T + 5, 1))

    def test_late_packet_dropped(self):
        self.agg.add(self.pkt(T, ATK["mac"], "10.0.0.4", "10.0.0.1", op=1))
        self.agg.flush(T + 3)                  # 1초 창 0, 1 은 이미 내보냄
        self.agg.add(self.pkt(T + 0.5, ATK["mac"], "10.0.0.4", "10.0.0.1", op=1))
        self.assertEqual(self.agg.late, 1)

    def test_only_syn_ports_count_toward_slow_scan(self):
        # SYN 플러드 피해자는 공격자의 무작위 포트로 응답한다. 이 포트를 세면 피해자가 스캐너로 보인다.
        from scapy.all import IP, TCP, Ether
        victim = "00:00:00:00:00:01"
        for i in range(50):
            p = (Ether(src=victim, dst=ATK["mac"]) / IP(src="10.0.0.1", dst="10.0.0.4")
                 / TCP(sport=80, dport=20000 + i, flags="RA"))
            p.time = T + i * 0.01
            self.agg.add(p)
        p = (Ether(src=victim, dst="00:00:00:00:00:fe") / IP(src="10.0.0.1", dst="10.0.0.254")
             / TCP(sport=40000, dport=8000, flags="S"))
        p.time = T + 0.6
        self.agg.add(p)
        rec = [r for r in self.agg.flush(None)[1][0] if r["host"]["mac"] == victim][0]
        self.assertEqual(rec["dst_port_values"], [8000])
        self.assertEqual(rec["dst_ports"], 51)      # AI 특징의 뜻은 그대로

    def test_handshakes_count_completed_connections_only(self):
        # 브라우저: SYN → SYN-ACK → ACK 로 연결이 맺어진다. SYN 플러드: SYN-ACK에 ACK 대신 RST (부록 P)
        from scapy.all import IP, TCP, Ether
        cli, srv = "00:00:00:00:00:01", "00:00:00:00:00:fe"

        def tcp(ts, src, dst, sip, dip, sport, dport, flags, ack=None):
            # 서버 순서 번호는 1000. 정상 클라이언트는 ACK 1001로 답한다
            seq = 1000 if flags == "SA" else 1
            ack = ack if ack is not None else (1001 if flags in ("A", "R") else 0)
            p = (Ether(src=src, dst=dst) / IP(src=sip, dst=dip)
                 / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack))
            p.time = ts
            self.agg.add(p)
        for i in range(3):                      # 맺어진 연결 3개
            tcp(T + 0.1 * i, cli, srv, "10.0.0.1", "10.0.0.254", 40000 + i, 80, "S")
            tcp(T + 0.1 * i + 0.01, srv, cli, "10.0.0.254", "10.0.0.1", 80, 40000 + i, "SA")
            tcp(T + 0.1 * i + 0.02, cli, srv, "10.0.0.1", "10.0.0.254", 40000 + i, 80, "A")
        for i in range(4):                      # 맺지 않은 SYN 4개 (RST로 끊음)
            tcp(T + 0.5 + 0.05 * i, cli, srv, "10.0.0.1", "10.0.0.254", 41000 + i, 80, "S")
            tcp(T + 0.51 + 0.05 * i, srv, cli, "10.0.0.254", "10.0.0.1", 80, 41000 + i, "SA")
            tcp(T + 0.52 + 0.05 * i, cli, srv, "10.0.0.1", "10.0.0.254", 41000 + i, 80, "R")
        for i in range(2):                      # SYN-ACK를 못 본 공격자가 ACK를 짐작해 보냄 (번호가 틀림)
            tcp(T + 0.8 + 0.05 * i, cli, srv, "10.0.0.1", "10.0.0.254", 42000 + i, 80, "S")
            tcp(T + 0.81 + 0.05 * i, srv, cli, "10.0.0.254", "10.0.0.1", 80, 42000 + i, "SA")
            tcp(T + 0.82 + 0.05 * i, cli, srv, "10.0.0.1", "10.0.0.254", 42000 + i, 80, "A", ack=12345)
        rec = [r for r in self.agg.flush(None)[1][0] if r["host"]["mac"] == cli][0]
        self.assertEqual((rec["tcp_syn"], rec["tcp_handshakes"]), (9, 3))

    def test_unsolicited_reply_for_own_address_is_marked(self):
        gw = "00:00:00:00:00:fe"
        for i in range(3):                      # 게이트웨이가 자기 주소를 알림 (등록된 것과 같음)
            self.agg.add(self.pkt(T + i * 0.1, gw, "10.0.0.254", "10.0.0.1"))
        self.agg.add(self.pkt(T + 0.5, ATK["mac"], "10.0.0.254", "10.0.0.1"))   # 공격자는 남의 주소
        recs = {r["host"]["mac"]: r for r in self.agg.flush(None)[1][0]}
        self.assertEqual((recs[gw]["arp_rep_unsolicited"], recs[gw]["arp_rep_unsolicited_own"]), (3, 3))
        self.assertEqual(recs[ATK["mac"]]["arp_rep_unsolicited_own"], 0)

    def test_unknown_mac_goes_to_null_segment(self):
        self.agg.add(self.pkt(T, "02:aa:bb:cc:dd:01", "10.0.0.9", "10.0.0.1", op=1))
        segs = self.agg.flush(None)[1][1]
        self.assertEqual([(s["sw"], s["port"], s["new_src_macs"]) for s in segs],
                         [(None, None, 1)])


if __name__ == "__main__":
    unittest.main()
