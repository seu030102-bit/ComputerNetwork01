"""eval/live_stats.py 와 제출 ZIP 스크립트의 정상 대조 경로 (합성 데이터, 실험 없이)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from eval.live_stats import metrics, parse_rehearsal, quartiles, summarize_md, wilson  # noqa: E402
from scripts.make_submission_zip import curated_run_record  # noqa: E402

START = 500.0


def mk(root: Path, name: str, *, rule=(), ai=(), blocks=(), attack="arp_spoof") -> str:
    d = root / "data" / "runs" / name
    d.mkdir(parents=True)
    (d / "labels.jsonl").write_text(json.dumps({"attack": attack, "start_ts": START}) + "\n")
    for fname, rows in (("alerts_rule.jsonl", rule), ("alerts_ai.jsonl", ai)):
        if rows:
            (d / fname).write_text("".join(json.dumps({"ts": START + t, "attack": attack}) + "\n" for t in rows))
    (d / "actions.jsonl").write_text("".join(
        json.dumps({"ts": START + t, "action": "block", "ok": True}) + "\n" for t in blocks))
    return f"data/runs/{name}"


class StatsTest(unittest.TestCase):
    def test_wilson_known_values(self):
        lo, hi = wilson(5, 5)
        self.assertAlmostEqual(lo, 0.566, places=2)
        self.assertEqual(hi, 1.0)
        lo, hi = wilson(0, 5)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(hi, 0.434, places=2)
        self.assertAlmostEqual(wilson(10, 10)[0], 0.722, places=2)

    def test_quartiles(self):
        self.assertEqual(quartiles([1.0, 2.0, 3.0, 4.0, 5.0]), (2.0, 3.0, 4.0))
        self.assertEqual(quartiles([7.0]), (7.0, 7.0, 7.0))

    def test_metrics_block_ai_and_evade(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            a = mk(root, "20261224-100000-arp_spoof", rule=[1.5], blocks=[1.7])
            b = mk(root, "20261224-100100-dhcp_starve_slow", ai=[1.6], blocks=[1.8])
            c = mk(root, "20261224-100200-dhcp_starve_slow", ai=[1.6], rule=[2.0], blocks=[1.8])
            d = mk(root, "20261224-100300-port_scan_slow")
            self.assertTrue(metrics(root / a, "block")["ok"])
            self.assertAlmostEqual(metrics(root / a, "block")["block"], 1.7)
            self.assertTrue(metrics(root / b, "ai")["ok"])
            self.assertFalse(metrics(root / c, "ai")["ok"])      # 규칙이 같이 탐지하면 AI 장면이 아님
            self.assertTrue(metrics(root / d, "evade")["ok"])
            self.assertFalse(metrics(root / a, "evade")["ok"])

    def test_parse_and_summarize(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            runs = [mk(root, f"20261224-10{i:02d}00-arp_spoof", rule=[1.5], blocks=[1.6 + i / 10]) for i in range(3)]
            md = root / "rehearsal-x.md"
            md.write_text("# x\n\n| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |\n|---|---|---|---|---|---|---|---|\n"
                          + "".join(f"| arp_spoof | block | 통과 | 1 | 1.5 | 1.6 | - | {r} |\n" for r in runs))
            self.assertEqual(len(parse_rehearsal(md)), 3)
            text = "\n".join(summarize_md(md, root))
            self.assertIn("3/3 (44–100%)", text)
            self.assertIn("| 0 |", text)

    def test_pool_merges_same_scene_across_tables(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            head = "| 장면 | 기대 | 판정 | 경보 | 탐지(초) | 차단(초) | 메모 | 실험 폴더 |\n|---|---|---|---|---|---|---|---|\n"
            mds = []
            for k in range(2):
                runs = [mk(root, f"2026122{k}-10{i:02d}00-arp_spoof", rule=[1.5], blocks=[1.6]) for i in range(5)]
                md = root / f"rehearsal-{k}.md"
                md.write_text(head + "".join(f"| arp_spoof | block | 통과 | 1 | 1.5 | 1.6 | - | {r} |\n" for r in runs))
                mds.append(md)
            text = "\n".join(summarize_md(mds, root, "두 표 합침"))
            self.assertIn("### 두 표 합침", text)
            self.assertIn("| arp_spoof | block | 10 | 10/10 (72–100%)", text)
            self.assertIn("### `rehearsal-0.md`", "\n".join(summarize_md(mds[0], root)))

    def test_submission_zip_includes_batch_normal_layout(self):
        base = ("data", "normal_baseline")
        self.assertTrue(curated_run_record(Path(*base, "20261224-152006", "20261224-152006-normal", "labels.jsonl")))
        self.assertTrue(curated_run_record(Path(*base, "20261223-141250-normal", "meta.json")))
        self.assertFalse(curated_run_record(Path(*base, "20261224-152006", "not-a-run", "labels.jsonl")))
        self.assertFalse(curated_run_record(Path(*base, "20261224-152006", "20261224-152006-normal", "capture.pcap")))


class TestQuietScene(unittest.TestCase):
    def test_quiet_passes_only_without_block(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            run = Path(d)
            self.assertFalse(metrics(run, "quiet")["ok"])          # 기록이 없으면 통과로 세지 않음
            (run / "meta.json").write_text("{}", encoding="utf-8")
            self.assertTrue(metrics(run, "quiet")["ok"])
            (run / "actions.jsonl").write_text(
                json.dumps({"action": "block", "ok": True, "ts": 1.0}) + "\n", encoding="utf-8")
            self.assertFalse(metrics(run, "quiet")["ok"])


if __name__ == "__main__":
    unittest.main()
