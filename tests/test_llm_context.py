"""capture/llm_context 검증: LLM 입력 슬라이스의 형식·용량·익명화 (P2, 15주차)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture import llm_context as lc  # noqa: E402
from common.records import endpoint, make  # noqa: E402
from llm import analyst  # noqa: E402

T = 1796100000.0
ATK = endpoint("00:00:00:00:00:04", "10.0.0.4", "s1", 4)
META = {"hosts": [
    {"role": "client", "mac": "00:00:00:00:00:01", "ip": "10.0.0.1"},
    {"role": "attacker", "mac": "00:00:00:00:00:04", "ip": "10.0.0.4"},
    {"role": "gateway", "mac": "00:00:00:00:00:fe", "ip": "10.0.0.254"},
    {"role": "dhcp_server", "mac": "00:00:00:00:00:fd", "ip": "10.0.0.253"}]}


def alert(attack="arp_spoof", attacker=ATK, ts=T, aid="rule-000001", **ev):
    return make("alert", ts=ts, alert_id=aid, detector="rule", source="x", attack=attack, score=1.0,
                attacker=attacker, victim=endpoint("00:00:00:00:00:01", "10.0.0.1", "s1", 1),
                feature_ts=ts, win=1, summary="비공개 요약 00:00:00:00:00:01",
                evidence=ev or {"arp_ip_conflicts": 1})


def host(ts, mac="00:00:00:00:00:04", ip="10.0.0.4", port=4, **f):
    base = {k: 0 for k in ("pkts", "bytes", "arp_req", "arp_rep", "arp_grat", "arp_rep_unsolicited",
                           "arp_ip_claims", "arp_ip_conflicts", "dhcp_offer", "dhcp_ack", "dhcp_discover",
                           "tcp_syn", "tcp_synack_in", "tcp_rst_in", "icmp_unreach_in", "dst_ips",
                           "dst_ports", "dns_resp")}
    base.update(top_dst_share=0.0, extra={"kitsune": [0.1] * 50})
    base.update(f)
    return make("feat_host", ts=ts, win=1, host=endpoint(mac, ip, "s1", port), **base)


def seg(ts, port=4, **f):
    base = {k: 0 for k in ("pkts", "bytes", "src_macs", "new_src_macs", "dhcp_discover", "dhcp_chaddrs",
                           "dhcp_offer", "dhcp_servers", "arp_rep", "tcp_syn")}
    base.update(f)
    return make("feat_seg", ts=ts, win=1, sw="s1", port=port, extra={}, **base)


def feats():
    out = []
    for i in range(-10, 3):
        out.append(host(T + i, pkts=3))
        out.append(host(T + i, mac="00:00:00:00:00:01", ip="10.0.0.1", port=1, pkts=10))
    out = [r for r in out if not (r["ts"] == T and r["host"]["mac"].endswith("04"))]
    out.append(host(T, pkts=9, arp_rep=6, arp_rep_unsolicited=6, arp_ip_conflicts=1, arp_ip_claims=1))
    return out


class SliceTest(unittest.TestCase):
    def test_same_fields_as_build_prompt_plus_context(self):
        al = alert()
        c = lc.build_context(al, feats(), meta=META)
        self.assertEqual(set(c) - {"context"}, set(json.loads(analyst.build_prompt(al))))
        self.assertEqual(c["attacker"], {"mac": "00:00:00:00:00:04", "ip": "10.0.0.4", "port": 4})

    def test_series_relative_time_and_attack_fields(self):
        c = lc.build_context(alert(), feats(), meta=META)["context"]
        self.assertEqual([r["t"] for r in c["series"]], [-3.0, -2.0, -1.0, 0.0, 1.0])
        t0 = next(r for r in c["series"] if r["t"] == 0.0)
        self.assertEqual(t0, {"t": 0.0, "pkts": 9, "arp_rep": 6, "arp_rep_unsolicited": 6,
                              "arp_ip_claims": 1, "arp_ip_conflicts": 1})
        self.assertNotIn("tcp_syn", json.dumps(c))              # 다른 공격 특징은 안 넣음
        self.assertEqual(c["baseline"], {"pkts": 3})
        self.assertEqual(c["lan"], {"active_hosts": 2, "pkts": 19, "attacker_share": 0.47})

    def test_no_private_fields(self):
        c = lc.build_context(alert(), feats(), meta=META)
        s = json.dumps(c, ensure_ascii=False)
        for k in ("alert_id", "summary", "victim", "feature_ts", "extra", "kitsune", "run_id", "비공개"):
            self.assertNotIn(k, s)
        self.assertNotIn(str(int(T)), s)                        # 절대 시각 없음

    def test_other_macs_aliased_attacker_kept(self):
        al = alert(attack="dhcp_rogue", dhcp_offer=3,
                   legit_dhcp_servers=["00:00:00:00:00:fd"], seen=["00:00:00:00:00:01", "aa:bb:cc:dd:ee:ff"])
        c = lc.build_context(al, feats(), meta=META)
        ev = c["evidence"]
        self.assertEqual(ev["legit_dhcp_servers"], ["dhcp_server"])
        self.assertEqual(ev["seen"], ["client-1", "other-1"])
        s = json.dumps(c)
        self.assertIn("00:00:00:00:00:04", s)
        self.assertNotIn("00:00:00:00:00:01", s)
        self.assertNotIn("attacker", json.dumps(ev))           # 역할 이름이 정답을 흘리지 않음

    def test_segment_scope_for_mac_flood(self):
        f = [seg(T + i, pkts=3, src_macs=1) for i in range(-6, 0)] + [seg(T, pkts=90, src_macs=30, new_src_macs=30)]
        al = alert(attack="mac_flood", attacker=endpoint(None, None, "s1", 4), src_macs=30)
        c = lc.build_context(al, f, meta=META)["context"]
        self.assertEqual(c["scope"], "port")
        self.assertEqual(c["series"][-1], {"t": 0.0, "pkts": 90, "src_macs": 30, "new_src_macs": 30})
        self.assertEqual(c["baseline"], {"pkts": 3, "src_macs": 1})

    def test_related_and_blocked(self):
        al = alert()
        others = [al, alert(ts=T + 3, aid="ai-1"), alert(ts=T + 30, aid="rule-9"),
                  alert(attack="syn_flood", attacker=endpoint("00:00:00:00:00:02"), ts=T + 1, aid="rule-2")]
        acts = [make("action", ts=T - 5, action="block", target=ATK, alert_id="rule-0", reason="x",
                     expires_ts=None, ok=True, install_ms=1.0)]
        c = lc.build_context(al, feats(), alerts=others, actions=acts, meta=META)["context"]
        self.assertEqual([r["t"] for r in c["related"]], [3.0])
        self.assertEqual(c["blocked"], {"action": "block", "t": -5.0})

    def test_size_cap_trims_in_order(self):
        al = alert(top_features=[{"feature": f"f{i}", "value": i} for i in range(4)])
        others = [alert(ts=T + i / 10, aid=f"r{i}") for i in range(1, 6)]
        full = lc.build_context(al, feats(), alerts=others, meta=META, max_chars=10_000)
        small = lc.build_context(al, feats(), alerts=others, meta=META, max_chars=lc.size(full) - 50)
        self.assertLessEqual(lc.size(small), lc.size(full) - 50)
        self.assertEqual(small["context"]["trimmed"][0], "related")
        tiny = lc.build_context(al, feats(), alerts=others, meta=META, max_chars=200)
        self.assertEqual([r["t"] for r in tiny["context"]["series"]], [0.0])   # 근거 창은 끝까지 남김
        self.assertIn("series", tiny["context"]["trimmed"])

    def test_missing_features_still_valid(self):
        c = lc.build_context(alert(), [], meta={})
        self.assertEqual(c["context"]["series"], [])
        self.assertNotIn("baseline", c["context"])


class RunAndAnalystTest(unittest.TestCase):
    def test_run_dir_and_analyst_hook(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "meta.json").write_text(json.dumps(META), encoding="utf-8")
            with open(d / "features_1s.jsonl", "w", encoding="utf-8") as fh:
                for r in feats():
                    fh.write(json.dumps(r) + "\n")
            al = alert()
            (d / "alerts_rule.jsonl").write_text(json.dumps(al) + "\n", encoding="utf-8")
            run = lc.Run(d)
            ctx = run.context(run.alerts[0])
            self.assertEqual(len(ctx["context"]["series"]), 5)
            self.assertEqual(analyst.build_prompt(al, ctx), json.dumps(ctx, ensure_ascii=False))
            self.assertEqual(analyst.build_prompt(al), analyst.build_prompt(al, None))   # 기본 동작 그대로

            sent = []

            class Fake:
                class messages:
                    @staticmethod
                    def create(**kw):
                        sent.append(kw)
                        good = {"summary": "client-1 쪽과 IP가 겹침", "evidence_points": ["충돌 1"],
                                "confidence": "높음", "recommendation": "확인 후 차단"}
                        return type("R", (), {"content": [type("B", (), {"text": json.dumps(good)})()]})()

            r = analyst.analyze(al, Fake(), context=ctx)
            self.assertEqual(r["source"], "llm")
            self.assertIn('"series"', sent[0]["messages"][0]["content"])


if __name__ == "__main__":
    unittest.main()
