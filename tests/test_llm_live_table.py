"""eval/llm_live_table.py 판정 (합성 실험 폴더로, API·Mininet 없이)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from eval.llm_live_table import calls_summary, models_used, render, row_for, since_epoch  # noqa: E402

START = 1000.0


def make_run(root: Path, name: str, *, alerts=None, alerts_file="alerts_llm.jsonl",
             actions=None, labeled=True) -> Path:
    d = root / name
    d.mkdir()
    if labeled:
        (d / "labels.jsonl").write_text(json.dumps(
            {"attack": "arp_spoof", "start_ts": START, "end_ts": START + 30}) + "\n")
    if alerts is not None:
        (d / alerts_file).write_text("".join(json.dumps(a) + "\n" for a in alerts))
    if actions is not None:
        (d / "actions.jsonl").write_text("".join(json.dumps(a) + "\n" for a in actions))
    return d


def alert(dt, detector="llm", attack="arp_spoof", fallback=False):
    ev = {"llm_fallback": True} if fallback else {}
    return {"ts": START + dt, "detector": detector, "attack": attack, "evidence": ev}


def block(dt, mac="00:00:00:00:00:04", ok=True):
    return {"ts": START + dt, "action": "block", "ok": ok, "target": {"mac": mac}}


class TableTest(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.root = Path(self._t.name)

    def tearDown(self):
        self._t.cleanup()

    def test_real_llm_detection(self):
        d = make_run(self.root, "20261221-100000-arp_spoof",
                     alerts=[alert(1.5)], actions=[block(1.8)])
        r = row_for(d)
        self.assertEqual((r["mode"], r["detector"], r["fallback"]), ("llm", "llm", "아니오"))
        self.assertAlmostEqual(r["detect"], 1.5)
        self.assertAlmostEqual(r["block"], 1.8)
        self.assertEqual((r["block_ok"], r["infra"]), ("예", "아니오"))

    def test_fallback_is_not_counted_as_llm_success(self):
        d = make_run(self.root, "20261221-100100-arp_spoof",
                     alerts=[alert(1.4, detector="rule", fallback=True)], actions=[block(1.7)])
        r = row_for(d)
        self.assertEqual((r["detector"], r["fallback"]), ("rule", "예"))
        text = render([r], (0, 3, calls_summary(Path("/nonexistent"))[2]))
        self.assertIn("LLM이 직접 판정해 탐지한 실험: 0건", text)
        self.assertIn("LLM 탐지는 미검증", text)

    def test_infra_block_flagged(self):
        d = make_run(self.root, "20261221-100200-arp_spoof", alerts=[alert(1.0)],
                     actions=[block(1.2, mac="00:00:00:00:00:fe")])
        self.assertEqual(row_for(d)["infra"], "예")

    def test_failed_block_and_wrong_type(self):
        d = make_run(self.root, "20261221-100300-arp_spoof",
                     alerts=[alert(2.0, attack="port_scan")], actions=[block(2.2, ok=False)])
        r = row_for(d)
        self.assertIsNone(r["detect"])
        self.assertEqual(r["block_ok"], "아니오")
        self.assertIn("유형이 공격과 다름", r["notes"])

    def test_early_alert_and_rule_mode(self):
        d = make_run(self.root, "20261221-100400-arp_spoof", alerts_file="alerts_rule.jsonl",
                     alerts=[alert(-3.0, detector="rule"), alert(1.1, detector="rule")],
                     actions=[block(1.3)])
        r = row_for(d)
        self.assertEqual((r["mode"], r["fallback"]), ("rule", "-"))
        self.assertAlmostEqual(r["detect"], 1.1)
        self.assertIn("공격 전 경보 1건", r["notes"])

    def test_normal_run_with_block_is_flagged(self):
        d = make_run(self.root, "20261221-100500-normal", labeled=False,
                     alerts=[], actions=[block(5.0)])
        self.assertIn("정상 구간 block 1건", row_for(d)["notes"])

    def test_capture_failure_unblock_and_wrong_first_type(self):
        d = make_run(self.root, "20261226-100000-arp_spoof",
                     alerts=[alert(2.0, attack="port_scan"), alert(5.0)],
                     actions=[block(2.1), {"ts": START + 6, "action": "unblock", "ok": True},
                              {"ts": START + 99, "action": "unblock", "ok": True}])
        r = row_for(d)
        self.assertEqual(r["unblocks"], 1)                 # 공격 구간 안의 해제만
        self.assertIn("첫 경보 유형이 port_scan", r["notes"])
        e = make_run(self.root, "20261226-100100-arp_spoof", alerts=[])
        (e / "features_1s.jsonl").write_text("")
        self.assertTrue(row_for(e)["capture_fail"])

    def test_calls_since_and_model(self):
        p = self.root / "c.jsonl"
        old, new = since_epoch("20261226-120000"), since_epoch("20261226-160000")
        p.write_text("".join(json.dumps(x) + "\n" for x in [
            {"ts": old, "ok": False, "model": "a"}, {"ts": new, "ok": True, "model": "gemini-x"}]))
        since = since_epoch("20261226-1543")
        self.assertEqual(calls_summary(p, since)[:2], (1, 0))
        self.assertEqual(models_used(p, since), "gemini-x")

    def test_calls_summary(self):
        p = self.root / "calls.jsonl"
        p.write_text("".join(json.dumps(x) + "\n" for x in [
            {"ok": True}, {"ok": False, "error_type": "NoKey"}, {"ok": False, "error_type": "NoKey"}]))
        ok, bad, errs = calls_summary(p)
        self.assertEqual((ok, bad, errs["NoKey"]), (1, 2, 2))


if __name__ == "__main__":
    unittest.main()
