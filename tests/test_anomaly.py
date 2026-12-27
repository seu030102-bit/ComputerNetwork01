"""처음 보는 공격 알림(model/anomaly.py) 시험."""
import inspect
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import endpoint, make, validate  # noqa: E402
from dashboard.load import notice_rows, summarize  # noqa: E402
from model import anomaly  # noqa: E402
from model.anomaly import HOLD, QUIET, REPEAT, Notifier, RangeDetector, learn, replay  # noqa: E402

T = 1_796_000_000.0


def host(ts, mac="00:00:00:00:00:04", **kw):
    return make("feat_host", ts=ts, win=1, host=endpoint(mac, "10.0.0.4", "s1", 4), **kw)


def notifier():
    return Notifier(RangeDetector({"max": {"feat_host:1": {k: 0 for k in anomaly.HOST} | {"tcp_syn": 8, "pkts": 100}}}))


class Range(unittest.TestCase):
    def test_margin(self):
        d = notifier().det
        self.assertEqual(d.over(host(T, tcp_syn=12)), [])                 # 8 × 1.5 까지는 정상
        self.assertEqual(d.over(host(T, tcp_syn=13))[0]["feature"], "tcp_syn")

    def test_completed_connections_and_many_servers_are_not_anomalies(self):
        # 실제 브라우저(부록 P·Q): 1초에 SYN 30개를 서버 20곳에 보내지만 모두 연결이 맺어진다
        d = notifier().det
        self.assertEqual(d.over(host(T, tcp_syn=30, tcp_synack_in=30, tcp_handshakes=30, dst_ips=20)), [])
        self.assertEqual(d.over(host(T, tcp_syn=30, tcp_handshakes=0))[0]["feature"], "tcp_syn")
        # 게이트웨이가 자기 주소를 알리는 ARP 응답도 이상이 아니다
        self.assertEqual(d.over(host(T, arp_rep_unsolicited=3, arp_rep_unsolicited_own=3)), [])

    def test_unlearned_window_is_not_an_anomaly(self):
        self.assertEqual(notifier().det.over({**host(T, tcp_syn=99), "win": 5}), [])

    def test_learn_ignores_attack_windows(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "features_1s.jsonl").write_text(
                "\n".join(json.dumps(host(T + s, tcp_syn=n)) for s, n in ((0, 3), (10, 500))), encoding="utf-8")
            (d / "labels.jsonl").write_text(json.dumps({"start_ts": T + 5}), encoding="utf-8")
            self.assertEqual(learn([d])["max"]["feat_host:1"]["tcp_syn"], 3)


class Notices(unittest.TestCase):
    def test_unexplained_anomaly_is_reported_after_hold(self):
        n = notifier()
        n.feed(host(T, tcp_syn=50), T)
        self.assertEqual(n.due(T + HOLD - 0.1), [])
        got = n.due(T + HOLD)
        self.assertEqual(len(got), 1)
        self.assertEqual(validate(got[0]), [])
        self.assertIn("TCP 연결 시도 50 (정상 최대 8)", got[0]["summary"])

    def test_alert_during_hold_explains_it(self):
        n = notifier()
        n.feed(host(T, tcp_syn=50), T)
        n.alert(T + 1)
        self.assertEqual(n.due(T + HOLD), [])

    def test_blocked_attack_that_keeps_going_stays_explained(self):
        """차단 뒤에는 경보가 다시 나지 않지만 공격 패킷은 계속 보인다."""
        n = notifier()
        n.alert(T)
        got = []
        for s in range(0, int(QUIET) * 3, 5):
            n.feed(host(T + s, tcp_syn=50), T + s)
            got += n.due(T + s + HOLD)
        self.assertEqual(got, [])
        late = T + QUIET * 5                       # 잠잠해진 뒤의 새 이상은 다시 알린다
        n.feed(host(late, tcp_syn=50), late)
        self.assertEqual(len(n.due(late + HOLD)), 1)

    def test_one_notice_for_simultaneous_places_and_rate_limit(self):
        n = notifier()
        n.feed(host(T, tcp_syn=20), T)
        n.feed(host(T, mac="00:00:00:00:00:01", tcp_syn=90), T)
        got = n.due(T + HOLD)
        self.assertEqual((len(got), got[0]["where"]["mac"], len(got[0]["others"])), (1, "00:00:00:00:00:01", 1))
        n.feed(host(T + 5, tcp_syn=50), T + 5)
        self.assertEqual(n.due(T + 5 + HOLD), [])
        n.feed(host(T + REPEAT, tcp_syn=50), T + REPEAT)
        self.assertEqual(len(n.due(T + REPEAT + HOLD)), 1)

    def test_cannot_block(self):
        """이 기능은 SDN으로 보내는 통로가 없어야 한다."""
        src = inspect.getsource(anomaly)
        self.assertNotIn("--inbox", src)
        self.assertNotIn("run_demo_sdn", src)

    def test_replay_and_dashboard(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            (d / "features_1s.jsonl").write_text(json.dumps(host(T, tcp_syn=50)), encoding="utf-8")
            got = replay(d, notifier().det)
            self.assertEqual(len(got), 1)
            (d / "notices.jsonl").write_text(json.dumps(got[0], ensure_ascii=False), encoding="utf-8")
            self.assertEqual(notice_rows(d)[0]["정상을 벗어난 값"], "tcp_syn 50/8")
            self.assertEqual(summarize(d)["n_alerts"], 0)


class Shipped(unittest.TestCase):
    def test_shipped_range_matches_features(self):
        base = json.loads(anomaly.RANGE.read_text(encoding="utf-8"))["max"]
        self.assertEqual(sorted(base), ["feat_host:1", "feat_host:5", "feat_seg:1", "feat_seg:5"])
        for k, v in base.items():
            self.assertEqual(set(v), set(anomaly.HOST if "host" in k else anomaly.SEG))


if __name__ == "__main__":
    unittest.main()
