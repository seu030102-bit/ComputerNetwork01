"""사전 차단·해제 실측 점검 (Mininet + OS-Ken, sudo 필요).

시나리오마다 새 네트워크·새 컨트롤러로 띄워 서로 영향을 주지 않게 한다.
리뷰(PR #13)에서 재현한 실패 항목이 고쳐졌는지 확인한다.

    sudo env PYTHONPATH=$PWD python3 sdn/preblock_check.py            # 전부
    sudo env PYTHONPATH=$PWD python3 sdn/preblock_check.py forged_request expiry
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

GW_IP, GW_MAC = "10.0.0.254", "00:00:00:00:00:fe"
H1, H2, H3, H4 = ("10.0.0.1", "00:00:00:00:00:01"), ("10.0.0.2", "00:00:00:00:00:02"), \
                 ("10.0.0.3", "00:00:00:00:00:03"), ("10.0.0.4", "00:00:00:00:00:04")

SEND = r'''
from scapy.all import ARP, Ether, sendp
import sys
op, psrc, hwsrc, pdst, eth_src = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
for _ in range(3):
    sendp(Ether(src=eth_src, dst="ff:ff:ff:ff:ff:ff") /
          ARP(op=op, psrc=psrc, hwsrc=hwsrc, pdst=pdst, hwdst="00:00:00:00:00:00"),
          iface=sys.argv[6], verbose=False)
'''


class Lab:
    def __init__(self, timeout: int = 300):
        self.tmp = Path(tempfile.mkdtemp(prefix="preblock-"))
        self.inbox = self.tmp / "inbox.jsonl"
        self.actions = self.tmp / "actions.jsonl"
        self.timeout = timeout
        self.ctrl = None
        self.net = None

    def __enter__(self):
        from mininet.clean import cleanup
        from mininet.net import Mininet
        from mininet.node import OVSSwitch, RemoteController
        from env.topo import LanTopo
        cleanup()
        env = {**os.environ, "SDN_INBOX": str(self.inbox), "SDN_ACTIONS": str(self.actions),
               "SDN_BLOCK_TIMEOUT": str(self.timeout), "PYTHONPATH": str(ROOT)}
        log = open(self.tmp / "osken.log", "w")
        self.ctrl = subprocess.Popen(["osken-manager", "sdn.l2_switch"], cwd=ROOT, env=env,
                                     stdout=log, stderr=subprocess.STDOUT)
        time.sleep(3)
        self.net = Mininet(topo=LanTopo(), controller=RemoteController,
                           switch=partial(OVSSwitch, protocols="OpenFlow13"),
                           autoSetMacs=False)
        self.net.start()
        time.sleep(2)
        return self

    def __exit__(self, *exc):
        if self.net:
            self.net.stop()
        if self.ctrl:
            self.ctrl.terminate()
            self.ctrl.wait(5)

    # -- helpers
    def ping(self, src: str, ip: str) -> bool:
        out = self.net.get(src).cmd(f"ping -c1 -W1 {ip}")
        return " 1 received" in out or "1 packets received" in out

    def forge(self, op: int, psrc: str, hwsrc: str, pdst: str, eth_src: str = H4[1]) -> None:
        f = self.tmp / "send.py"
        f.write_text(SEND)
        self.net.get("h4").cmd(f"python3 {f} {op} {psrc} {hwsrc} {pdst} {eth_src} h4-eth0")
        time.sleep(1.5)

    def neigh(self, host: str, ip: str) -> str:
        out = self.net.get(host).cmd(f"ip neigh show {ip}")
        return out.strip().split("lladdr ")[-1].split()[0] if "lladdr" in out else ""

    def acts(self) -> list[dict]:
        if not self.actions.exists():
            return []
        return [json.loads(x) for x in self.actions.read_text().splitlines() if x.strip()]

    def alert(self, mac: str | None, port: int | None, attack: str = "arp_spoof") -> None:
        rec = {"type": "alert", "alert_id": f"chk-{time.time():.0f}", "ts": time.time(),
               "attack": attack, "detector": "rule", "summary": "check",
               "attacker": {"mac": mac, "ip": None, "sw": "s1", "port": port}}
        with open(self.inbox, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        time.sleep(1.2)

    def unblock(self, mac: str | None = None, port: int | None = None) -> None:
        with open(self.inbox, "a") as fh:
            fh.write(json.dumps({"cmd": "unblock", "mac": mac, "port": port,
                                 "reason": "check"}) + "\n")
        time.sleep(1.2)

    def flows(self) -> int:
        out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"],
                             capture_output=True, text=True).stdout
        return sum(1 for line in out.splitlines() if "actions=drop" in line)


def pre_targets(lab: Lab) -> set[str]:
    return {a["target"]["mac"] for a in lab.acts() if a["action"] == "pre_drop" and a["ok"]}


# ── 시나리오 ────────────────────────────────────────────────

def forged_reply(lab):
    lab.ping("h1", GW_IP)
    lab.forge(2, GW_IP, H4[1], H1[0])
    return (pre_targets(lab) == {H4[1]} and lab.neigh("h1", GW_IP) in ("", GW_MAC)
            and lab.ping("h1", GW_IP))


def forged_request(lab):
    lab.ping("h1", GW_IP)
    lab.forge(1, GW_IP, H4[1], H1[0])
    return (pre_targets(lab) == {H4[1]} and lab.neigh("h1", GW_IP) in ("", GW_MAC)
            and lab.ping("h1", GW_IP))


def attacker_first(lab):
    lab.forge(2, GW_IP, H4[1], H1[0])          # 게이트웨이보다 먼저 주장
    ok = pre_targets(lab) == {H4[1]}
    return ok and lab.ping("h2", GW_IP) and lab.ping("h1", GW_IP)


def body_forge(lab):
    lab.forge(2, H2[0], H2[1], H3[0], eth_src=H4[1])   # 이더넷은 h4, 본문은 h2
    return pre_targets(lab) == {H4[1]} and lab.ping("h3", H2[0])


def expiry(lab):
    lab.alert(H4[1], 4)
    blocked = not lab.ping("h4", H1[0])
    time.sleep(lab.timeout + 3)
    return blocked and lab.ping("h4", H1[0])


def unblock_port(lab):
    lab.alert(H4[1], 4)
    blocked = not lab.ping("h4", H1[0])
    lab.unblock(port=4)
    return blocked and lab.ping("h4", H1[0]) and lab.flows() == 0


def unblock_mac_then_stay_free(lab):
    lab.alert(H4[1], 4)
    blocked = not lab.ping("h4", H1[0])
    lab.unblock(mac=H4[1])
    lab.ping("h4", H1[0])
    lab.ping("h4", H2[0])                      # ARP를 다시 내도 곧바로 재차단되면 안 됨
    time.sleep(2)
    return blocked and lab.ping("h4", H1[0])


def pre_drop_unblock(lab):
    lab.forge(2, GW_IP, H4[1], H1[0])
    dropped = lab.flows() >= 1
    lab.unblock(mac=H4[1])
    return dropped and lab.flows() == 0


def _segment_block(lab, module: str, attack: str, rate: str):
    """구간 경보(MAC·포트 없음)가 packet_in으로 찾은 실제 포트(4)를 차단하는지."""
    lab.net.get("h4").cmd(f"cd {ROOT} && LAB_OK=1 PYTHONPATH={ROOT} python3 -m {module} "
                          f"--iface h4-eth0 --rate {rate} --duration 3")
    lab.alert(None, None, attack=attack)
    blocks = [a for a in lab.acts() if a["action"] == "block" and a["ok"]]
    return (len(blocks) == 1 and blocks[0]["target"]["port"] == 4
            and not lab.ping("h4", H1[0]) and lab.ping("h1", GW_IP))


def segment_mac_flood(lab):
    return _segment_block(lab, "env.attacks.mac_flood", "mac_flood", "300")


def segment_dhcp_starve(lab):
    return _segment_block(lab, "env.attacks.dhcp_exhaust", "dhcp_starve", "30")


def segment_alert_without_flood(lab):
    """공격이 없는데 구간 경보만 오면(오탐) 아무 포트도 막지 않는다."""
    lab.ping("h1", GW_IP)
    lab.alert(None, None, attack="mac_flood")
    return (not [a for a in lab.acts() if a["action"] == "block" and a["ok"]]
            and lab.ping("h4", H1[0]))

def infra_not_blocked(lab):
    """탐지기가 정상 DHCP 서버·게이트웨이를 지목해도(AI 오탐) 차단하지 않는다."""
    lab.alert("00:00:00:00:00:fd", 6, attack="dhcp_rogue")
    lab.alert(GW_MAC, 5, attack="arp_spoof")
    blocks = [a for a in lab.acts() if a["action"] == "block"]
    return not blocks and lab.flows() == 0 and lab.ping("h1", GW_IP)



SCENARIOS = {
    "forged_reply": (forged_reply, 300),
    "forged_request": (forged_request, 300),
    "attacker_first": (attacker_first, 300),
    "body_forge": (body_forge, 300),
    "expiry": (expiry, 6),
    "unblock_port": (unblock_port, 300),
    "unblock_mac_then_stay_free": (unblock_mac_then_stay_free, 300),
    "pre_drop_unblock": (pre_drop_unblock, 300),
    "segment_mac_flood": (segment_mac_flood, 300),
    "segment_dhcp_starve": (segment_dhcp_starve, 300),
    "segment_alert_without_flood": (segment_alert_without_flood, 300),
    "infra_not_blocked": (infra_not_blocked, 300),
}


def main() -> int:
    if os.geteuid() != 0:
        print("sudo로 실행하세요", file=sys.stderr)
        return 2
    names = sys.argv[1:] or list(SCENARIOS)
    bad = 0
    for n in names:
        fn, timeout = SCENARIOS[n]
        with Lab(timeout) as lab:
            try:
                ok = bool(fn(lab))
            except Exception as exc:  # noqa: BLE001
                ok = False
                print(f"  ! {n}: {exc!r}")
        print(f"{'PASS' if ok else 'FAIL'}  {n}")
        bad += not ok
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
