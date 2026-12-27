"""model/live_infer.py 실시간 AI 판정 검증 (scikit-learn·joblib 필요, 없으면 건너뜀)."""

import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:
    import joblib  # noqa: F401
    from sklearn.ensemble import RandomForestClassifier  # noqa: F401
    HAVE_SK = True
except ImportError:
    HAVE_SK = False

from common.records import endpoint, make, write  # noqa: E402

T = 1763357400.0
ATK = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)
H1 = endpoint("00:00:00:00:00:01", "10.0.0.1", "s1", 1)
FAKE = endpoint("de:ad:be:ef:00:01", None, None, None)


def feat(ep, ts, **kw):
    return make("feat_host", ts=ts, win=1, host=ep, **kw)


def tiny_model(path: Path) -> None:
    """arp_ip_conflicts>0 → arp_spoof, 작은 패킷 1개 → mac_flood, 나머지 normal."""
    import joblib
    from sklearn.ensemble import RandomForestClassifier
    from model.dataset import FEATURES
    X, y = [], []
    for i in range(30):
        X.append([1 if f == "win" else 5 + i if f == "pkts" else 0 for f in FEATURES]); y.append("normal")
        X.append([1 if f in ("win", "arp_ip_conflicts") else 3 if f == "arp_rep" else 0
                  for f in FEATURES]); y.append("arp_spoof")
        X.append([1 if f in ("win", "pkts") else 60 if f == "bytes" else 0
                  for f in FEATURES]); y.append("mac_flood")
    clf = RandomForestClassifier(n_estimators=10, random_state=0).fit(X, y)
    joblib.dump({"model": clf, "features": FEATURES, "classes": clf.classes_.tolist()}, path)


@unittest.skipUnless(HAVE_SK, "scikit-learn 없음")
class TestLiveAi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.model = self.dir / "m.joblib"
        tiny_model(self.model)
        self.run = self.dir / "run"
        self.run.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def live(self, **kw):
        from model.infer import AiDetector
        from model.live_infer import LiveAi
        det = AiDetector(self.model, 0.5, {ATK["mac"], H1["mac"]}, single_thread=True)
        return LiveAi(self.run, det, **kw)

    def test_alert_written_and_timed(self):
        live = self.live()
        self.assertIsNone(live.feed(feat(H1, T + 1, pkts=8)))
        a = live.feed(feat(ATK, T + 2, arp_ip_conflicts=1, arp_rep=3, extra={"lag_ms": 310.0}))
        self.assertEqual(a["attack"], "arp_spoof")
        self.assertEqual(a["detector"], "ai")
        self.assertIn("decision_ms", a["evidence"])
        t = live.close()
        self.assertEqual((t["records"], t["alerts"]), (2, 1))
        self.assertEqual(t["decision_ms"]["n"], 2)
        self.assertEqual(t["feature_lag_ms"]["median"], 310.0)
        saved = json.loads((self.run / "ai_timing.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["alerts"], 1)
        lines = (self.run / "alerts_ai.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)

    def test_shap_evidence(self):
        try:
            import shap  # noqa: F401
        except ImportError:
            self.skipTest("shap 없음")
        live = self.live()
        a = live.feed(feat(ATK, T + 2, arp_ip_conflicts=1, arp_rep=3))
        ev = a["evidence"]
        self.assertEqual(ev["method"], "shap")
        top = [t["feature"] for t in ev["top_features"]]
        self.assertTrue({"arp_ip_conflicts", "arp_rep"} & set(top), top)
        self.assertTrue(all(t["shap"] > 0 for t in ev["top_features"]))
        self.assertIn("근거", a["summary"])
        t = live.close()
        self.assertEqual(t["explain_ms"]["n"], 1)

    def test_registered_host_is_not_dhcp_starve_or_mac_flood(self):
        # 가짜 MAC을 만드는 공격(mac_flood·dhcp_starve)을 등록된 기기에 붙이지 않는다 (부록 P)
        from model.infer import AiDetector
        det = AiDetector(self.model, 0.5, {ATK["mac"], H1["mac"]})
        det.explain = False
        rec = feat(H1, T, pkts=1, bytes=60)
        self.assertIsNone(det.decide(rec, [1.0 if c == "mac_flood" else 0.0 for c in det.classes],
                                     det.vector(rec), alert_ts=T))
        a = None
        for i in range(3):                      # 가짜 MAC 플러드: 처음 보는 MAC이 잇달아 나타남
            fake = feat(endpoint(f"de:ad:be:ef:01:0{i}", None, None, None), T + i * 0.1, pkts=1, bytes=60)
            a = det.decide(fake, [1.0 if c == "mac_flood" else 0.0 for c in det.classes],
                           det.vector(fake), alert_ts=T) or a
        self.assertEqual(a["attack"], "mac_flood")

    def test_long_present_unregistered_device_is_not_dhcp_starve(self):
        # 실제 LAN(CTU-18): 등록되지 않았지만 몇 시간째 있던 기기가 주소를 다시 요청했다 → 가짜 MAC 공격이 아님 (부록 Q)
        from model.infer import AiDetector
        det = AiDetector(self.model, 0.5, {ATK["mac"], H1["mac"]})
        det.explain = False
        pr = [1.0 if c == "mac_flood" else 0.0 for c in det.classes]
        phones = [endpoint(f"a4:5e:60:00:00:0{i}", None, None, None) for i in range(4)]
        for i, ph in enumerate(phones):         # 처음 나타난 뒤
            r = feat(ph, T + i, pkts=5, bytes=600)
            det.decide(r, pr, det.vector(r), alert_ts=T)
        late = feat(phones[0], T + 3600, pkts=1, bytes=342)
        self.assertIsNone(det.decide(late, pr, det.vector(late), alert_ts=T + 3600))

    def test_fake_mac_unattributed_and_dedup(self):
        live = self.live()
        for i in range(2):                      # 처음 보는 MAC 2개까지는 판정하지 않음
            self.assertIsNone(live.feed(feat(endpoint(f"de:ad:be:ef:01:0{i}", None, None, None),
                                             T + 0.5 + i * 0.1, pkts=1, bytes=60)))
        a = live.feed(feat(FAKE, T + 1, pkts=1, bytes=60))
        self.assertEqual(a["attack"], "mac_flood")
        self.assertIsNone(a["attacker"]["mac"])
        # 같은 (공격, 미지정 공격자)는 10초 안에 다시 내지 않음
        other = endpoint("de:ad:be:ef:00:02", None, None, None)
        self.assertIsNone(live.feed(feat(other, T + 3, pkts=1, bytes=60)))
        live.close()

    def test_inbox_and_seg_ignored(self):
        inbox = self.dir / "sdn" / "inbox.jsonl"
        live = self.live(inbox=inbox)
        self.assertIsNone(live.feed(make("feat_seg", ts=T, win=1, sw="s1", port=4)))
        live.feed(feat(ATK, T + 2, arp_ip_conflicts=1, arp_rep=3))
        live.close()
        self.assertEqual(len(inbox.read_text(encoding="utf-8").splitlines()), 1)

    def test_follows_growing_file(self):
        """파일에 줄이 나중에 붙어도 따라 읽어 판정."""
        from capture.follow import follow_many
        f1 = self.run / "features_1s.jsonl"

        def writer():
            with open(f1, "w", encoding="utf-8") as fh:
                write(fh, feat(H1, T + 1, pkts=8))
                fh.flush()
                time.sleep(0.3)
                write(fh, feat(ATK, T + 2, arp_ip_conflicts=1, arp_rep=3))
                fh.flush()
        th = threading.Thread(target=writer)
        th.start()
        live = self.live()
        for rec in follow_many([f1, self.run / "features_5s.jsonl"], idle_timeout=1.0, poll=0.05):
            live.feed(rec)
        th.join()
        t = live.close()
        self.assertEqual((t["records"], t["alerts"]), (2, 1))


if __name__ == "__main__":
    unittest.main()
