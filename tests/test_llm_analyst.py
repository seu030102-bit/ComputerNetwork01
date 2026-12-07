"""llm/analyst 검증 (API·네트워크 불필요: 가짜 클라이언트 사용)."""

import json
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import endpoint, make  # noqa: E402
from llm import analyst  # noqa: E402

T = 1796100000.0
ATK = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)
DHCP = endpoint("00:00:00:00:00:fd", "10.0.0.253", "s1", 6)
SEG = endpoint(None, None, "s1", None)
GOOD = {"summary": "h4가 ARP를 위조함", "evidence_points": ["충돌 3회"],
        "confidence": "높음", "recommendation": "포트 4를 차단할지 확인"}


def alert(attack="arp_spoof", attacker=ATK, detector="rule", score=1.0, aid="rule-000001", **ev):
    return make("alert", ts=T, alert_id=aid, detector=detector, source="x", attack=attack,
                score=score, attacker=attacker, victim=None, feature_ts=T, win=1,
                summary="비공개 요약", evidence=ev or {"arp_ip_conflicts": 3})


class Fake:
    """messages.create(...)가 text를 돌려주거나 예외를 내는 가짜 anthropic 클라이언트."""

    def __init__(self, text=None, exc=None):
        self.calls = []
        outer = self

        class _M:
            def create(self, **kw):
                outer.calls.append(kw)
                if exc:
                    raise exc
                return SimpleNamespace(content=[SimpleNamespace(text=text)])
        self.messages = _M()


class TestTemplate(unittest.TestCase):
    def test_every_known_attack_has_text(self):
        for atk in analyst._TEMPLATES:
            r = analyst.analyze(alert(atk))
            self.assertEqual((r["source"], r["mode"]), ("template", "approval"), atk)
            self.assertTrue(r["summary"] and r["recommendation"], atk)

    def test_unknown_attack_falls_back_to_generic(self):
        r = analyst.analyze(alert("normal"))
        self.assertIn("사람이 확인", r["recommendation"])

    def test_evidence_points_use_labels(self):
        r = analyst.analyze(alert("syn_flood", tcp_syn=40, dst_ports=1))
        self.assertTrue(any("SYN 수 40" in p for p in r["evidence_points"]))

    def test_confidence_from_score(self):
        self.assertEqual(analyst.analyze(alert(score=1.0))["confidence"], "높음")
        self.assertEqual(analyst.analyze(alert(score=0.7))["confidence"], "중간")
        self.assertEqual(analyst.analyze(alert(score=0.3))["confidence"], "낮음")


class TestWarnings(unittest.TestCase):
    def test_infra_attacker_warned_on_template(self):
        r = analyst.analyze(alert("dhcp_rogue", DHCP, detector="ai", score=0.99))
        self.assertTrue(any("차단하지 말 것" in w for w in r["warnings"]))

    def test_infra_warning_survives_llm_output(self):
        r = analyst.analyze(alert("dhcp_rogue", DHCP), Fake(json.dumps(GOOD, ensure_ascii=False)))
        self.assertEqual(r["source"], "llm")
        self.assertTrue(any("차단하지 말 것" in w for w in r["warnings"]))

    def test_no_target_warned(self):
        r = analyst.analyze(alert("mac_flood", SEG))
        self.assertTrue(any("차단 대상을 정할 수 없다" in w for w in r["warnings"]))

    def test_ordinary_attacker_has_no_infra_warning(self):
        r = analyst.analyze(alert())
        self.assertFalse(any("정상 인프라" in w for w in r["warnings"]))

    def test_blocked_status(self):
        acts = [{"action": "block", "ok": True, "alert_id": "rule-000001",
                 "target": {"port": 4}}]
        self.assertIsNotNone(analyst.find_block("rule-000001", acts))
        self.assertIsNone(analyst.find_block("rule-000002", acts))
        self.assertIsNone(analyst.find_block("rule-000001", [{**acts[0], "ok": False}]))
        r = analyst.analyze(alert(), block=acts[0])
        self.assertTrue(any("이미 차단되어 있다(포트 4)" in w for w in r["warnings"]))

    def test_segment_alert_blocked_is_not_contradictory(self):
        # 구간 경보라도 차단 기록이 있으면 "대상을 정할 수 없다"를 같이 말하지 않는다
        blk = {"action": "block", "ok": True, "alert_id": "rule-000001", "target": {"port": 4}}
        w = analyst.analyze(alert("mac_flood", SEG), block=blk)["warnings"]
        self.assertTrue(any("이미 차단" in x for x in w))
        self.assertFalse(any("정할 수 없다" in x for x in w))

    def test_infra_attacker_recommendation_is_not_block(self):
        r = analyst.analyze(alert("dhcp_rogue", DHCP, detector="ai", score=0.99))
        self.assertIn("차단하지 말고", r["recommendation"])
        self.assertIn("정상 인프라", r["summary"])

    def test_llm_cannot_recommend_blocking_infra(self):
        bad = {**GOOD, "recommendation": "해당 MAC과 포트 6을 즉시 차단하세요"}
        r = analyst.analyze(alert("dhcp_rogue", DHCP), Fake(json.dumps(bad, ensure_ascii=False)))
        self.assertEqual(r["source"], "llm")
        self.assertNotIn("즉시 차단", r["recommendation"])
        self.assertIn("차단하지 말고", r["recommendation"])


class TestLlmPath(unittest.TestCase):
    def test_valid_response_used(self):
        c = Fake(json.dumps(GOOD, ensure_ascii=False))
        r = analyst.analyze(alert(), c)
        self.assertEqual((r["source"], r["summary"]), ("llm", GOOD["summary"]))
        self.assertEqual(r["mode"], "approval")
        self.assertEqual(len(c.calls), 1)

    def test_code_fence_accepted(self):
        c = Fake("```json\n" + json.dumps(GOOD, ensure_ascii=False) + "\n```")
        self.assertEqual(analyst.analyze(alert(), c)["source"], "llm")

    def test_bad_responses_fall_back(self):
        bad = ["", "죄송합니다", "{not json}",
               json.dumps({**GOOD, "confidence": "아주 높음"}),
               json.dumps({**GOOD, "summary": ""}),
               json.dumps({**GOOD, "evidence_points": "문자열"}),
               json.dumps({k: v for k, v in GOOD.items() if k != "recommendation"})]
        for text in bad:
            r = analyst.analyze(alert(), Fake(text))
            self.assertEqual(r["source"], "template", text)

    def test_api_error_falls_back(self):
        r = analyst.analyze(alert(), Fake(exc=TimeoutError("timeout")))
        self.assertEqual(r["source"], "template")

    def test_no_client_means_no_call(self):
        self.assertEqual(analyst.analyze(alert(), None)["source"], "template")

    def test_long_text_clipped(self):
        c = Fake(json.dumps({**GOOD, "recommendation": "가" * 5000}, ensure_ascii=False))
        self.assertLessEqual(len(analyst.analyze(alert(), c)["recommendation"]), analyst.MAX_TEXT)

    def test_prompt_sends_only_needed_fields(self):
        p = json.loads(analyst.build_prompt(alert(aid="secret-id")))
        self.assertEqual(set(p), {"attack", "detector", "score", "win", "attacker", "evidence"})
        self.assertEqual(set(p["attacker"]), {"mac", "ip", "port"})
        self.assertNotIn("secret-id", analyst.build_prompt(alert(aid="secret-id")))
        self.assertNotIn("비공개 요약", analyst.build_prompt(alert()))

    def test_system_prompt_forbids_deciding(self):
        self.assertIn("결정하지 말고", analyst._SYSTEM)


class TestInvented(unittest.TestCase):
    def test_invented_mac_rejected(self):
        bad = {**GOOD, "summary": "00:00:00:00:00:99가 ARP를 위조함"}
        r = analyst.analyze(alert(), Fake(json.dumps(bad, ensure_ascii=False)))
        self.assertEqual(r["source"], "template")

    def test_invented_ip_rejected(self):
        bad = {**GOOD, "recommendation": "10.9.9.9를 차단"}
        r = analyst.analyze(alert(), Fake(json.dumps(bad, ensure_ascii=False)))
        self.assertEqual(r["source"], "template")

    def test_ids_from_the_alert_are_fine(self):
        ok = {**GOOD, "summary": "00:00:00:00:00:04(10.0.0.4)가 ARP를 위조함"}
        r = analyst.analyze(alert(), Fake(json.dumps(ok, ensure_ascii=False)))
        self.assertEqual(r["source"], "llm")


class TestClient(unittest.TestCase):
    def _env(self, **kw):
        base = {k: v for k, v in os.environ.items() if k not in ("ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY_FILE")}
        return mock.patch.dict(os.environ, {**base, **kw}, clear=True)

    def test_no_key_no_client(self):
        with self._env(ANTHROPIC_API_KEY_FILE="/nonexistent/key"):
            self.assertIsNone(analyst.read_api_key())
            self.assertIsNone(analyst.make_client())

    def test_key_from_env(self):
        with self._env(ANTHROPIC_API_KEY=" sk-test ", ANTHROPIC_API_KEY_FILE="/nonexistent/key"):
            self.assertEqual(analyst.read_api_key(), "sk-test")

    def test_key_from_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "k"
            f.write_text("sk-file\n", encoding="utf-8")
            with self._env(ANTHROPIC_API_KEY_FILE=str(f)):
                self.assertEqual(analyst.read_api_key(), "sk-file")

    def test_empty_file_is_no_key(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "k"
            f.write_text("  \n", encoding="utf-8")
            with self._env(ANTHROPIC_API_KEY_FILE=str(f)):
                self.assertIsNone(analyst.read_api_key())


if __name__ == "__main__":
    unittest.main()
