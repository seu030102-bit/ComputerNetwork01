"""eval/hybrid.py 검증: 규칙+AI → 혼합 경보, evaluate.py가 3자로 집계하는지."""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import endpoint, make, validate, write  # noqa: E402
from eval import evaluate, hybrid  # noqa: E402

T = 1763357400.0
ATK = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)
NOMAC = endpoint(None, None, "s1", 4)


def alert(det, i, ts, attack="arp_spoof", atk=ATK):
    return make("alert", ts=ts, alert_id=f"{det}-{i:06d}", detector=det,
                source="x", attack=attack, score=1.0 if det == "rule" else 0.9,
                attacker=atk, victim=None, feature_ts=ts, win=1, summary="s", evidence={})


class TestCombine(unittest.TestCase):
    def test_or_takes_earliest_and_dedups(self):
        rule = [alert("rule", 1, T + 3), alert("rule", 2, T + 13)]
        ai = [alert("ai", 1, T + 2), alert("ai", 2, T + 6)]
        hy = hybrid.combine(rule, ai, "or")
        # T+2(ai) 채택, T+3·T+6은 10초 안이라 묶임, T+13은 새 경보
        self.assertEqual([round(h["ts"] - T) for h in hy], [2, 13])
        self.assertTrue(all(h["detector"] == "hybrid" for h in hy))
        self.assertEqual(hy[0]["evidence"]["detector"], "ai")
        for h in hy:
            self.assertEqual(validate(h), [])

    def test_and_needs_both_within_window(self):
        rule = [alert("rule", 1, T + 3), alert("rule", 2, T + 40, "syn_flood")]
        ai = [alert("ai", 1, T + 5), alert("ai", 2, T + 60, "syn_flood")]
        hy = hybrid.combine(rule, ai, "and")
        self.assertEqual(len(hy), 1)                     # syn_flood는 20초 차이 → 불일치
        self.assertEqual(hy[0]["ts"], T + 5)             # 둘 다 낸 시각(늦은 쪽)
        self.assertEqual(hy[0]["evidence"]["confirmed_by"], "ai-000001")

    def test_and_fills_attacker_from_partner(self):
        rule = [alert("rule", 1, T + 3, "mac_flood", atk=NOMAC)]
        ai = [alert("ai", 1, T + 4, "mac_flood", atk=ATK)]
        hy = hybrid.combine(rule, ai, "and")
        self.assertEqual(hy[0]["attacker"]["mac"], ATK["mac"])

    def test_and_rejects_different_attackers(self):
        other = endpoint("00:00:00:00:00:02", "10.0.0.2", "s1", 2)
        hy = hybrid.combine([alert("rule", 1, T + 3)], [alert("ai", 1, T + 4, atk=other)], "and")
        self.assertEqual(hy, [])

    def test_and_picks_partner_with_same_attacker(self):
        other = endpoint("00:00:00:00:00:02", "10.0.0.2", "s1", 2)
        ai = [alert("ai", 1, T + 2, atk=other), alert("ai", 2, T + 4)]
        hy = hybrid.combine([alert("rule", 1, T + 3)], ai, "and")
        self.assertEqual(hy[0]["evidence"]["confirmed_by"], "ai-000002")

    def test_and_keeps_two_confirmed_attackers(self):
        other = endpoint("00:00:00:00:00:02", "10.0.0.2", "s1", 2)
        rule = [alert("rule", 1, T + 3), alert("rule", 2, T + 4, atk=other)]
        ai = [alert("ai", 1, T + 3.5), alert("ai", 2, T + 4.5, atk=other)]
        hy = hybrid.combine(rule, ai, "and")
        self.assertEqual([h["attacker"]["mac"] for h in hy], [ATK["mac"], other["mac"]])
        self.assertEqual([h["alert_id"] for h in hy], ["hybrid-000001", "hybrid-000002"])

    def test_bad_mode(self):
        with self.assertRaises(ValueError):
            hybrid.combine([], [], "vote")


class TestThreeWayEvaluate(unittest.TestCase):
    def test_evaluate_reports_rule_ai_hybrid(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            d.mkdir()
            with open(d / "labels.jsonl", "w", encoding="utf-8") as fh:
                write(fh, make("label", ts=T + 60, attack_id="a01", attack="arp_spoof",
                               start_ts=T, end_ts=T + 60, attacker=ATK, target=None,
                               evasive=False, params={}))
            with open(d / "alerts_rule.jsonl", "w", encoding="utf-8") as fh:
                write(fh, alert("rule", 1, T + 4))
            with open(d / "alerts_ai.jsonl", "w", encoding="utf-8") as fh:
                write(fh, alert("ai", 1, T + 2))
            n = hybrid.run(d, "or")
            self.assertEqual(n, 1)
            r = evaluate.evaluate_run(d)
            self.assertEqual(set(r["per_det"]), {"rule", "ai", "hybrid"})
            self.assertAlmostEqual(r["per_det"]["rule"]["det_time"], 4.0)
            self.assertAlmostEqual(r["per_det"]["hybrid"]["det_time"], 2.0)

    def test_missing_detector_skips_and_removes_stale_output(self):
        for present in ("alerts_rule.jsonl", "alerts_ai.jsonl"):
            for mode in ("or", "and"):
                with tempfile.TemporaryDirectory() as t:
                    d = Path(t)
                    with open(d / present, "w", encoding="utf-8") as fh:
                        write(fh, alert("rule" if "rule" in present else "ai", 1, T + 4))
                    (d / hybrid.OUT).write_text("", encoding="utf-8")
                    self.assertIsNone(hybrid.run(d, mode))
                    self.assertFalse((d / hybrid.OUT).exists())

    def test_empty_detector_file_still_listed(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-normal"
            d.mkdir()
            (d / "labels.jsonl").write_text("", encoding="utf-8")
            (d / "alerts_rule.jsonl").write_text("", encoding="utf-8")
            (d / "alerts_ai.jsonl").write_text("", encoding="utf-8")
            hybrid.run(d)
            r = evaluate.evaluate_run(d)
            self.assertEqual(set(r["per_det"]), {"rule", "ai", "hybrid"})
            self.assertTrue(all(m["fp_normal"] == 0 for m in r["per_det"].values()))


if __name__ == "__main__":
    unittest.main()
