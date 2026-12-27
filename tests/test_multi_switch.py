"""스위치 여러 대·동시 공격자 (env.run을 읽는 시험 하나만 Mininet 필요)."""

import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import endpoint, make  # noqa: E402
from env.rehearsal import Result, judge, with_postcheck  # noqa: E402

T = 1798290000.0
H4 = endpoint("00:00:00:00:00:04", "10.0.0.4", "s2", 4)
H5 = endpoint("00:00:00:00:00:05", "10.0.0.5", "s3", 7)


def in_multi(code: str, topo: str = "multi") -> str:
    """LAB_TOPO는 import 시점에 정해지므로 새 프로세스에서 확인."""
    env = {**os.environ, "LAB_TOPO": topo, "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8"}
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       env=env, cwd=ROOT, encoding="utf-8")
    if r.returncode:
        raise AssertionError(r.stderr)
    return r.stdout.strip()


class TestTopology(unittest.TestCase):
    def test_single_is_unchanged(self):
        from env.hosts import SWITCHES, TRUNKS
        self.assertEqual((SWITCHES, TRUNKS), (["s1"], []))

    def test_multi_ports_do_not_collide_with_trunks(self):
        out = in_multi(
            "import json;from env.hosts import *;"
            "print(json.dumps([[[h.sw,h.port] for h in HOSTS],"
            "{s:sorted(trunk_ports(s)) for s in SWITCHES}]))")
        ports, trunks = json.loads(out)
        self.assertEqual(len({tuple(p) for p in ports}), len(ports))
        self.assertEqual(trunks, {"s1": [10, 11], "s2": [10], "s3": [10]})
        self.assertFalse([p for p in ports if p[1] in trunks[p[0]]])

    @unittest.skipUnless(importlib.util.find_spec("mininet"), "Mininet 없음 (GitHub 자동 테스트)")
    def test_capture_mirrors_host_ports_only(self):
        out = in_multi("from env.run import _capture_steps;print('\\n'.join(_capture_steps()))")
        mirrors = [ln for ln in out.splitlines() if "create mirror" in ln]
        self.assertEqual(len(mirrors), 3)
        self.assertFalse([m for m in mirrors if "eth10" in m or "eth11" in m or "select-all" in m])


class TestLargeTopology(unittest.TestCase):
    """규모 확장 시험용 망(LAB_TOPO=large): 스위치 10대 트리, 정상 PC 40대 추가."""

    def setUp(self):
        out = in_multi(
            "import json;from env.hosts import *;"
            "print(json.dumps([[[h.name,h.role,h.mac,h.ip,h.sw,h.port] for h in HOSTS],SWITCHES,TRUNKS,"
            "{s:sorted(trunk_ports(s)) for s in SWITCHES}]))", "large")
        self.hosts, self.sws, self.trunks, self.tports = json.loads(out)

    def test_size_and_unique_addresses(self):
        self.assertEqual((len(self.sws), len(self.hosts)), (10, 47))
        for col in (0, 2, 3):
            self.assertEqual(len({h[col] for h in self.hosts}), 47)
        pool = [int(h[3].rsplit(".", 1)[1]) for h in self.hosts if h[0].startswith("c")]
        self.assertTrue(all(10 <= x < 100 for x in pool))        # DHCP 풀(.100~.150)과 겹치지 않음

    def test_ports_unique_and_not_trunks(self):
        ports = [(h[4], h[5]) for h in self.hosts]
        self.assertEqual(len(set(ports)), len(ports))
        self.assertFalse([p for p in ports if p[1] in self.tports[p[0]]])
        self.assertEqual({h[4] for h in self.hosts}, set(self.sws))   # 모든 스위치에 호스트가 있어 미러가 생긴다

    def test_switches_form_a_tree(self):
        self.assertEqual(len(self.trunks), len(self.sws) - 1)
        seen, todo = {"s1"}, ["s1"]
        while todo:
            s = todo.pop()
            for a, _pa, b, _pb in self.trunks:
                for x, y in ((a, b), (b, a)):
                    if x == s and y not in seen:
                        seen.add(y)
                        todo.append(y)
        self.assertEqual(seen, set(self.sws))                     # 이어져 있고, 링크 수가 n-1이라 고리가 없다

    def test_large_scenarios_use_large_topology(self):
        from env.scenarios import LARGE, SCENARIOS
        self.assertIn("large_normal_5min", LARGE)
        self.assertTrue(all(SCENARIOS[n].topo == "large" for n in LARGE))
        self.assertEqual(SCENARIOS["large_two_arp"].also[0].attacker, "h5")

    @unittest.skipUnless(importlib.util.find_spec("mininet"), "Mininet 없음 (GitHub 자동 테스트)")
    def test_far_pairs_are_checked(self):
        out = in_multi("from env.run import innocent_pairs;print(innocent_pairs())", "large")
        self.assertIn("'gw'", out)
        self.assertGreater(out.count("('c"), 2)


class TestJudgeMany(unittest.TestCase):
    def label(self, atk, attack):
        return make("label", ts=T + 20, attack_id="a01", attack=attack, start_ts=T, end_ts=T + 20,
                    attacker=atk, target=None, evasive=False, params={})

    def alert(self, atk, attack, dt):
        return make("alert", ts=T + dt, alert_id="r", detector="rule", source="x", attack=attack,
                    score=1.0, attacker=atk, victim=None, feature_ts=T, win=1, summary="", evidence={})

    def block(self, tgt, dt):
        return make("action", ts=T + dt, action="block", target=tgt, alert_id="r", reason="",
                    expires_ts=None, ok=True, install_ms=1.0)

    def test_both_attackers_must_be_blocked(self):
        labels = [self.label(H4, "arp_spoof"), self.label(H5, "arp_spoof")]
        alerts = [self.alert(H4, "arp_spoof", 1), self.alert(H5, "arp_spoof", 2)]
        one = judge("m", "block", labels, alerts, [self.block(H4, 1.1)])
        self.assertFalse(one.ok)
        self.assertIn("arp_spoof(s3:7) 차단 없음", one.note)
        both = judge("m", "block", labels, alerts, [self.block(H4, 1.1), self.block(H5, 2.5)])
        self.assertTrue(both.ok, both.note)
        self.assertEqual((both.detect_s, both.block_s), (2, 2.5))

    def test_same_port_number_on_another_switch_is_wrong(self):
        labels = [self.label(H4, "mac_flood"), self.label(H5, "mac_flood")]
        seg = self.alert(endpoint(), "mac_flood", 1)
        res = judge("m", "block", labels, [seg],
                    [self.block(endpoint(sw="s2", port=4), 1), self.block(endpoint(sw="s1", port=7), 1)])
        self.assertIn("공격자가 아닌 대상 차단 1건", res.note)

    def test_postcheck_failure_fails_the_scene(self):
        r = Result("m", "block", True, 1, 1.0, 1.0, "-", "")
        self.assertTrue(with_postcheck(r, {"notes": "x, postcheck=5/5"}).ok)
        self.assertFalse(with_postcheck(r, {"notes": "x, postcheck=3/5"}).ok)
        self.assertIs(with_postcheck(r, {"notes": "x"}), r)


CONTROLLER = r'''
import os, sys, tempfile, time, json
d = tempfile.mkdtemp()
os.environ.update(SDN_INBOX=d + "/in.jsonl", SDN_ACTIONS=d + "/act.jsonl")
from unittest import mock
from sdn.l2_switch import L2Switch
from common.records import endpoint, make
from os_ken.lib.packet import arp, ethernet, packet
sw = L2Switch()
sw._stop.set()
dps = {i: mock.MagicMock(id=i) for i in (1, 2, 3)}
sw.datapaths.update(dps)
GW, BAD = "00:00:00:00:00:fe", "00:00:00:00:00:04"
def claim(dpid, port, mac):
    p = packet.Packet()
    p.add_protocol(ethernet.ethernet(ethertype=0x0806, src=mac, dst="ff:ff:ff:ff:ff:ff"))
    p.add_protocol(arp.arp(opcode=2, src_mac=mac, src_ip="10.0.0.254", dst_ip="10.0.0.1"))
    return sw._handle_arp_pre_drop(dps[dpid], p, mac, port)
out = {"gw_edge": claim(1, 5, GW), "gw_trunk": claim(2, 10, GW),
       "gw_cloned_on_s2": claim(2, 4, GW), "attacker": claim(2, 4, BAD)}
now = time.time()
for i in range(30):
    for dpid, port in ((2, 4), (3, 7), (1, 10), (1, 11), (2, 10), (3, 10)):
        if not sw._is_trunk(dpid, port):
            sw.portwatch.seen(now, dpid, port, f"02:00:00:00:{dpid:02x}:{i:02x}")
sw.block_from_alert(make("alert", ts=now, alert_id="r1", detector="rule", source="mac_flood",
    attack="mac_flood", score=1.0, attacker=endpoint(), victim=None, feature_ts=now, win=1,
    summary="", evidence={}))
from pathlib import Path
admin = Path(d + "/admin.jsonl"); admin.touch()
os.environ["SDN_ADMIN_INBOX"] = str(admin)
sw._stop.clear()
import threading
threading.Thread(target=sw._watch_inbox, daemon=True).start()
time.sleep(0.5)
from dashboard.load import request_unblock
request_unblock(None, 7, admin)
time.sleep(0.7)
sw._stop.set()
out["actions"] = [[a["action"], a["target"]["sw"], a["target"]["port"]]
                  for a in map(json.loads, open(d + "/act.jsonl"))]
out["left"] = sorted([k[0], k[2]] for k in sw._blocked)
print("RESULT" + json.dumps(out)); sys.stdout.flush(); os._exit(0)
'''


class TestController(unittest.TestCase):
    def test_trunks_are_trusted_and_every_attacker_port_is_blocked(self):
        try:
            import os_ken  # noqa: F401
        except ImportError:
            self.skipTest("os_ken 없음")
        out = json.loads(in_multi(CONTROLLER).split("RESULT")[1])
        self.assertFalse(out["gw_edge"])
        self.assertFalse(out["gw_trunk"])           # 연결 포트로 온 진짜 게이트웨이는 통과
        self.assertTrue(out["gw_cloned_on_s2"])     # 다른 스위치에서 게이트웨이 MAC을 복제하면 버림
        self.assertTrue(out["attacker"])
        blocks = [a[1:] for a in out["actions"] if a[0] == "block"]
        self.assertEqual(sorted(blocks), [["s2", 4], ["s3", 7]])    # 연결 포트는 막지 않음
        self.assertIn(["unblock", "s3", 7], out["actions"])
        self.assertEqual(out["left"], [[2, 4]])


if __name__ == "__main__":
    unittest.main()
