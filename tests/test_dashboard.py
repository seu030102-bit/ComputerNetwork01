"""dashboard/load.py, notify.py 검증 (Streamlit 불필요)."""

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import endpoint, make, write  # noqa: E402
from dashboard import load, notify  # noqa: E402

T = 1763357400.0
ATK = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)


def build(d: Path):
    d.mkdir(parents=True, exist_ok=True)
    (d / "meta.json").write_text(json.dumps({
        "v": 1, "run_id": d.name, "scenario": "arp_spoof",
        "hosts": [{"name": "h4", "role": "attacker", **ATK}]}), encoding="utf-8")
    with open(d / "labels.jsonl", "w", encoding="utf-8") as fh:
        write(fh, make("label", ts=T + 60, attack_id="a01", attack="arp_spoof",
                       start_ts=T + 30, end_ts=T + 60, attacker=ATK, target=None,
                       evasive=False, params={}))
    with open(d / "alerts_rule.jsonl", "w", encoding="utf-8") as fh:
        write(fh, make("alert", ts=T + 45, alert_id="rule-1", detector="rule",
                       source="arp_conflict", attack="arp_spoof", score=1.0,
                       attacker=ATK, victim=None, feature_ts=T + 45, win=1,
                       summary="게이트웨이 사칭", evidence={}))
    with open(d / "alerts_ai.jsonl", "w", encoding="utf-8") as fh:
        write(fh, make("alert", ts=T + 46, alert_id="ai-1", detector="ai",
                       source="rf-v1", attack="arp_spoof", score=0.93,
                       attacker=ATK, victim=None, feature_ts=T + 46, win=5,
                       summary="AI 유사", evidence={}))


class TestLoad(unittest.TestCase):
    def test_summary_counts_detectors(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            build(d)
            s = load.summarize(d)
            self.assertEqual(s["n_alerts"], 2)
            self.assertEqual(s["by_detector"], {"rule": 1, "ai": 1})
            self.assertEqual(s["attacks"], ["arp_spoof"])

    def test_alert_rows_sorted_and_fielded(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            build(d)
            rows = load.alert_rows(d)
            self.assertEqual(len(rows), 2)
            self.assertLessEqual(rows[0]["시각"], rows[1]["시각"])  # 시각순
            self.assertEqual(rows[0]["공격자MAC"], "00:00:00:00:00:04")
            self.assertIn("탐지기", rows[0])

    def test_list_runs_reverse_order(self):
        with tempfile.TemporaryDirectory() as t:
            base = Path(t)
            for name in ("20260101-000000-a", "20260102-000000-b"):
                build(base / name)
            runs = load.list_runs(base)
            self.assertEqual([r.name for r in runs],
                             ["20260102-000000-b", "20260101-000000-a"])

    def test_missing_files_safe(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "empty"
            d.mkdir()
            self.assertEqual(load.load_alerts(d), [])
            self.assertEqual(load.load_meta(d), {})


class TestNotify(unittest.TestCase):
    def alert(self, attack="arp_spoof"):
        return make("alert", ts=T + 45, alert_id="rule-1", detector="rule",
                    source="x", attack=attack, score=0.93, attacker=ATK, victim=None,
                    feature_ts=T + 45, win=1, summary="사칭 탐지", evidence={})

    def test_payload_structure(self):
        p = notify.format_alert(self.alert())
        self.assertIn("embeds", p)
        emb = p["embeds"][0]
        self.assertIn("arp_spoof", emb["title"])
        self.assertEqual(emb["description"], "사칭 탐지")
        names = {f["name"] for f in emb["fields"]}
        self.assertEqual(names, {"탐지기", "확신도", "공격자"})

    def test_color_differs_by_attack(self):
        c1 = notify.format_alert(self.alert("arp_spoof"))["embeds"][0]["color"]
        c2 = notify.format_alert(self.alert("mac_flood"))["embeds"][0]["color"]
        self.assertNotEqual(c1, c2)

    def test_confidence_percent(self):
        emb = notify.format_alert(self.alert())["embeds"][0]
        conf = next(f["value"] for f in emb["fields"] if f["name"] == "확신도")
        self.assertEqual(conf, "93%")


class TestGroupAlerts(unittest.TestCase):
    def _alert(self, ts, attack="arp_spoof", mac="00:00:00:00:00:04", already_blocked=False):
        atk = endpoint(mac, "10.0.0.4", "s1", 4)
        evidence = {"already_blocked": True} if already_blocked else {}
        return make("alert", ts=ts, alert_id=f"rule-{int(ts)}", detector="rule",
                    source="x", attack=attack, score=1.0, attacker=atk, victim=None,
                    feature_ts=ts, win=1, summary="test", evidence=evidence)

    def test_single_alert_passthrough(self):
        a = self._alert(T + 10)
        result = notify.group_alerts([a], window=30.0)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["count"], 1)

    def test_same_attack_within_window_grouped(self):
        alerts = [self._alert(T + 10), self._alert(T + 20), self._alert(T + 35)]
        result = notify.group_alerts(alerts, window=30.0)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["count"], 3)
        self.assertAlmostEqual(result[0]["first_ts"], T + 10)
        self.assertAlmostEqual(result[0]["last_ts"], T + 35)

    def test_different_attacks_not_grouped(self):
        alerts = [self._alert(T + 10, "arp_spoof"), self._alert(T + 11, "mac_flood")]
        result = notify.group_alerts(alerts, window=30.0)
        self.assertEqual(len(result), 2)

    def test_outside_window_new_group(self):
        alerts = [self._alert(T + 10), self._alert(T + 50)]
        result = notify.group_alerts(alerts, window=30.0)
        self.assertEqual(len(result), 2)

    def test_already_blocked_suppressed(self):
        alerts = [
            self._alert(T + 10, already_blocked=False),
            self._alert(T + 20, already_blocked=True),
        ]
        result = notify.group_alerts(alerts, window=30.0)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["count"], 1)

    def test_all_blocked_returns_empty(self):
        alerts = [self._alert(T + 10, already_blocked=True),
                  self._alert(T + 20, already_blocked=True)]
        result = notify.group_alerts(alerts, window=30.0)
        self.assertEqual(result, [])

    def test_grouped_format_includes_count(self):
        alerts = [self._alert(T + 10), self._alert(T + 20)]
        grouped = notify.group_alerts(alerts, window=30.0)
        payload = notify.format_alert(grouped[0])
        self.assertIn("2건", payload["embeds"][0]["title"])

    def test_single_format_no_count(self):
        a = self._alert(T + 10)
        grouped = notify.group_alerts([a], window=30.0)
        payload = notify.format_alert(grouped[0])
        self.assertNotIn("건]", payload["embeds"][0]["title"])


class TestLive(unittest.TestCase):
    def test_file_sizes_returns_existing(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            build(d)
            sizes = load.file_sizes(d)
            self.assertIn("alerts_rule.jsonl", sizes)
            self.assertIn("alerts_ai.jsonl", sizes)
            self.assertIsInstance(sizes["alerts_rule.jsonl"], int)
            self.assertGreater(sizes["alerts_rule.jsonl"], 0)

    def test_file_sizes_ignores_missing(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "empty"
            d.mkdir()
            self.assertEqual(load.file_sizes(d), {})

    def test_file_sizes_detects_growth(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            build(d)
            before = load.file_sizes(d)
            with open(d / "alerts_rule.jsonl", "a", encoding="utf-8") as fh:
                write(fh, make("alert", ts=T + 50, alert_id="rule-2", detector="rule",
                               source="arp_conflict", attack="arp_spoof", score=1.0,
                               attacker=ATK, victim=None, feature_ts=T + 50, win=1,
                               summary="추가 경보", evidence={}))
            after = load.file_sizes(d)
            self.assertGreater(after["alerts_rule.jsonl"], before["alerts_rule.jsonl"])

    def test_is_live_fresh_file(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            build(d)
            # 방금 만든 파일 → 60초 임계치 내 → True
            self.assertTrue(load.is_live(d, threshold=60))

    def test_is_live_no_files(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "empty"
            d.mkdir()
            self.assertFalse(load.is_live(d, threshold=60))

    def test_is_live_zero_threshold(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            build(d)
            # threshold=0 이면 "0초 이내에 수정" → 항상 False
            self.assertFalse(load.is_live(d, threshold=0))


class TestActionRows(unittest.TestCase):
    def _build_with_action(self, d: Path):
        build(d)
        with open(d / "actions.jsonl", "w", encoding="utf-8") as fh:
            write(fh, make("action", ts=T + 50, action="block",
                           target=ATK, alert_id="rule-1", reason="arp_spoof탐지",
                           expires_ts=None, ok=True, install_ms=12.3))

    def test_action_rows_fields(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            self._build_with_action(d)
            rows = load.action_rows(d)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["조치"], "block")
            self.assertEqual(rows[0]["대상MAC"], "00:00:00:00:00:04")
            self.assertEqual(rows[0]["결과"], "✅")
            self.assertEqual(rows[0]["경보ID"], "rule-1")

    def test_action_rows_failed(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            build(d)
            with open(d / "actions.jsonl", "w", encoding="utf-8") as fh:
                write(fh, make("action", ts=T + 50, action="block",
                               target=ATK, alert_id=None, reason="실패",
                               expires_ts=None, ok=False, install_ms=0.0))
            rows = load.action_rows(d)
            self.assertEqual(rows[0]["결과"], "❌")

    def test_action_rows_empty(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "20260101-000000-arp_spoof"
            build(d)
            self.assertEqual(load.action_rows(d), [])


class TestLlmAnalysis(unittest.TestCase):
    def _analysis(self, alert_id="rule-1", source="llm"):
        return {"alert_id": alert_id, "attack": "arp_spoof",
                "mode": "approval", "source": source,
                "summary": "h4가 ARP를 위조함", "evidence_points": ["충돌 3회"],
                "confidence": "높음", "recommendation": "차단 확인",
                "warnings": [], "analysis_ts": T + 60}

    def test_load_empty(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "run"
            d.mkdir()
            self.assertEqual(load.load_llm_analysis(d), {})

    def test_save_and_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "run"
            build(d)
            rec = self._analysis()
            load.save_llm_analysis(d, rec)
            result = load.load_llm_analysis(d)
            self.assertIn("rule-1", result)
            self.assertEqual(result["rule-1"]["source"], "llm")
            self.assertEqual(result["rule-1"]["summary"], "h4가 ARP를 위조함")

    def test_overwrite_existing_id(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "run"
            build(d)
            load.save_llm_analysis(d, self._analysis(source="template"))
            load.save_llm_analysis(d, self._analysis(source="llm"))
            result = load.load_llm_analysis(d)
            self.assertEqual(result["rule-1"]["source"], "llm")
            self.assertEqual(len(result), 1)

    def test_multiple_ids_stored(self):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t) / "run"
            build(d)
            load.save_llm_analysis(d, self._analysis("rule-1"))
            load.save_llm_analysis(d, self._analysis("ai-1"))
            result = load.load_llm_analysis(d)
            self.assertEqual(set(result.keys()), {"rule-1", "ai-1"})


class TestNotifyLlm(unittest.TestCase):
    def _alert(self, aid="rule-1"):
        return make("alert", ts=T + 45, alert_id=aid, detector="rule",
                    source="x", attack="arp_spoof", score=1.0, attacker=ATK, victim=None,
                    feature_ts=T + 45, win=1, summary="원본 요약", evidence={})

    def test_no_llm_summary_uses_original(self):
        p = notify.format_alert(self._alert())
        self.assertEqual(p["embeds"][0]["description"], "원본 요약")

    def test_llm_summary_appended(self):
        p = notify.format_alert(self._alert(), llm_summary="h4가 ARP를 위조함")
        desc = p["embeds"][0]["description"]
        self.assertIn("원본 요약", desc)
        self.assertIn("h4가 ARP를 위조함", desc)
        self.assertIn("🤖", desc)

    def test_llm_summary_max_two_sentences(self):
        long = "첫 문장. 둘째 문장. 셋째 문장. 넷째 문장."
        p = notify.format_alert(self._alert(), llm_summary=long)
        desc = p["embeds"][0]["description"]
        self.assertNotIn("셋째", desc)
        self.assertNotIn("넷째", desc)

    def test_empty_llm_summary_unchanged(self):
        p_no = notify.format_alert(self._alert())
        p_empty = notify.format_alert(self._alert(), llm_summary="")
        self.assertEqual(p_no["embeds"][0]["description"],
                         p_empty["embeds"][0]["description"])


class TestLiveView(unittest.TestCase):
    """실험이 도는 동안(meta.json이 아직 없음) 대시보드가 보여 주는 것."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.now = time.time()
        self.run_dir = self.base / time.strftime("%Y%m%d-%H%M%S-multi_two_arp", time.localtime(self.now - 5))
        self.run_dir.mkdir()
        rows = [{"type": "feat_host", "ts": self.now - 2, "pkts": 3},
                {"type": "feat_host", "ts": self.now - 2, "pkts": 4},
                {"type": "feat_host", "ts": self.now - 1, "pkts": 5}]
        text = "".join(json.dumps(r) + "\n" for r in rows) + '{"type": "feat_ho'      # 쓰는 중인 줄
        (self.run_dir / "features_1s.jsonl").write_text(text, encoding="utf-8")
        self.live = self.base / "live_actions.jsonl"
        old, load.LIVE_ACTIONS = load.LIVE_ACTIONS, self.live
        self.addCleanup(setattr, load, "LIVE_ACTIONS", old)

    def act(self, action, dt, port, sw, mac=None, ttl=300):
        return {"type": "action", "ts": self.now + dt, "action": action, "ok": True,
                "target": {"mac": mac, "ip": None, "sw": sw, "port": port},
                "expires_ts": self.now + ttl if action != "unblock" else None}

    def test_running_experiment_is_listed_with_live_blocks(self):
        self.live.write_text("".join(json.dumps(a) + "\n" for a in (
            self.act("block", -100, 1, "s1"), self.act("block", -1, 4, "s2"))), encoding="utf-8")
        self.assertEqual(load.list_runs(self.base), [self.run_dir])
        self.assertEqual(load.summarize(self.run_dir)["scenario"], "multi_two_arp")
        self.assertEqual([a["target"]["port"] for a in load.load_actions(self.run_dir)], [4])
        self.assertEqual([r["패킷/초"] for r in load.traffic_rows(self.run_dir)], [7, 5])

    def test_finished_experiment_uses_its_own_record(self):
        (self.run_dir / "meta.json").write_text("{}", encoding="utf-8")
        self.live.write_text(json.dumps(self.act("block", -1, 4, "s2")) + "\n", encoding="utf-8")
        self.assertFalse(load.is_running(self.run_dir))
        self.assertEqual(load.load_actions(self.run_dir), [])

    def test_clock_is_readable(self):
        ts = time.mktime((2026, 12, 27, 1, 45, 54, 0, 0, -1)) + 0.93
        self.assertEqual(load.clock(ts), "01:45:54.9")

    def test_blocked_now_drops_released_and_expired(self):
        acts = [self.act("block", 0, 4, "s2", mac="aa"), self.act("block", 0, 7, "s3"),
                self.act("block", 0, 2, "s2", ttl=-1), self.act("unblock", 1, 7, "s3")]
        self.assertEqual([a["target"]["port"] for a in load.blocked_now(acts, self.now)], [4])

    def test_unblock_request(self):
        inbox = self.base / "admin.jsonl"
        self.assertTrue(load.request_unblock("aa", 4, inbox))       # 컨트롤러가 없으면 파일도 만들지 않음
        self.assertFalse(inbox.exists())
        inbox.touch()
        self.assertTrue(load.request_unblock(None, None, inbox))
        self.assertEqual(load.request_unblock("aa", 4, inbox), "")
        rec = json.loads(inbox.read_text(encoding="utf-8"))
        self.assertEqual((rec["cmd"], rec["mac"], rec["port"]), ("unblock", "aa", 4))

    def test_clip_outside_run_dir_is_ignored(self):
        (self.run_dir / "alert_pcaps").mkdir()
        (self.run_dir / "alert_pcaps" / "r.pcap").write_bytes(b"x")
        (self.base / "secret").write_bytes(b"x")
        (self.run_dir / "alert_pcaps" / "index.jsonl").write_text(
            '{"alert_id":"r","file":"alert_pcaps/r.pcap"}\n{"alert_id":"e","file":"../secret"}\n', encoding="utf-8")
        self.assertEqual([r["alert_id"] for r in load.clip_rows(self.run_dir)], ["r"])


if __name__ == "__main__":
    unittest.main()
