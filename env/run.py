"""실험 1회 실행기 (P1).

하는 일:
  1. Mininet 실험망을 띄움 (topo.py)
  2. data/runs/<run_id>/meta.json 기록 (hosts.py에서 생성 → 토폴로지와 항상 일치)
  3. (선택) 스위치 전체 트래픽을 capture.pcap 으로 캡처
  4. 정상 트래픽을 흘림 (traffic/normal.py)
  5. 시나리오의 공격을 공격자 호스트에서 실행 (env/attacks/*)
  6. 공격 시작·끝 시각으로 labels.jsonl 기록 (data-format.md 2.1)
  7. 정리하고 종료

실행 (project/ 폴더에서, root 필요):
    sudo python3 env/run.py arp_spoof
    sudo python3 env/run.py mac_flood --no-pcap
    sudo python3 env/run.py arp_spoof --controller remote   # OS-Ken 붙일 때

완료 후 검사:
    python3 common/records.py check data/runs/<run_id>
"""

from __future__ import annotations

import argparse
import os
import random
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
for _pre in ("multi", "large"):                            # hosts.py를 읽기 전에 정해야 함
    if any(x.startswith(_pre + "_") for x in sys.argv[1:]):
        os.environ.setdefault("LAB_TOPO", _pre)

from common.records import make, write                      # noqa: E402
from env.hosts import (HOSTS, SWITCH, SWITCHES, TOPO, by_name,  # noqa: E402
                       by_role, one)
from env.scenarios import Scenario, get                      # noqa: E402
from env.topo import LanTopo                                 # noqa: E402

HTTP_PORT = 8000
DHCP_POOL = ("10.0.0.100", "10.0.0.150")


def _child_env() -> str:
    """호스트 안에서 공격·트래픽 스크립트를 실행할 때 붙이는 환경변수."""
    # exec: 종료 신호가 셸이 아니라 프로그램에 바로 가게 한다
    return f"exec env PYTHONPATH={ROOT} LAB_OK=1 LAB_TOPO={TOPO} "


MON_PORT = "mon0"  # 캡처 전용 OVS 내부 포트 (호스트와 연결 안 됨)
MON_BRIDGE = "smon"  # 스위치가 여러 대일 때 미러를 한곳에 모으는 캡처 전용 브리지


def _capture_steps() -> list[str]:
    """캡처 설정 명령. 스위치가 여러 대면 각 스위치의 '호스트 포트로 들어온' 패킷만 미러링한다.

    그래야 스위치 사이를 지나는 패킷이 두 번 세어지지 않는다(입구 스위치에서 딱 한 번).
    """
    if TOPO == "single":
        return [
            f"ovs-vsctl add-port {SWITCH} {MON_PORT} "
            f"-- set interface {MON_PORT} type=internal",
            f"ip link set {MON_PORT} up",
            f"ovs-vsctl -- --id=@p get port {MON_PORT} "
            f"-- --id=@m create mirror name=m0 select-all=true output-port=@p "
            f"-- set bridge {SWITCH} mirrors=@m",
        ]
    steps = [f"ovs-vsctl add-br {MON_BRIDGE} -- set-fail-mode {MON_BRIDGE} secure"]
    mirrors = []
    for sw in SWITCHES:
        steps += [
            f"ip link add mon-{sw} type veth peer name col-{sw}",
            f"sysctl -qw net.ipv6.conf.mon-{sw}.disable_ipv6=1 net.ipv6.conf.col-{sw}.disable_ipv6=1",
            f"ip link set mon-{sw} up && ip link set col-{sw} up",
            f"ovs-vsctl add-port {MON_BRIDGE} col-{sw}",
            f"ovs-vsctl add-port {sw} mon-{sw}",
        ]
        ports = [h.port for h in HOSTS if h.sw == sw]
        gets = " ".join(f"-- --id=@h{p} get port {sw}-eth{p}" for p in ports)
        mirrors.append(
            f"ovs-vsctl -- --id=@o get port mon-{sw} {gets} "
            f"-- --id=@m create mirror name=m-{sw} output-port=@o "
            f"select-src-port={','.join(f'@h{p}' for p in ports)} "
            f"-- set bridge {sw} mirrors=@m")
    return steps + mirrors + [
        # mon0은 마지막에: live.py가 이 포트가 생기는 것을 보고 붙는다
        f"ovs-vsctl add-port {MON_BRIDGE} {MON_PORT} "
        f"-- set interface {MON_PORT} type=internal ofport_request=100",
        f"ip link set {MON_PORT} up",
        f"ovs-ofctl add-flow {MON_BRIDGE} priority=10,in_port=100,actions=drop",
        f"ovs-ofctl add-flow {MON_BRIDGE} priority=1,actions=output:100",
    ]


def _clear_multi_capture() -> None:
    import subprocess
    cmds = [f"ovs-vsctl --if-exists del-br {MON_BRIDGE}"]
    cmds += [f"ip link del mon-{sw}" for sw in sorted(set(SWITCHES) | {"s1", "s2", "s3"})]
    for c in cmds:
        subprocess.run(c, shell=True, capture_output=True)


def start_capture(net, pcap_path: Path):
    """스위치 s1의 모든 포트를 전용 모니터 포트(mon0)로 미러링해 pcap으로 저장.

    mon0은 호스트에 연결되지 않은 내부 포트라 트래픽을 주입하지 않고 복사본만 받습니다.
    실패하면 None을 돌려주고 캡처를 건너뜁니다. 오류는 capture.log에 남깁니다.
    """
    import subprocess
    log = pcap_path.with_suffix(".log")
    steps = _capture_steps()
    keep_pcap = os.environ.get("LAB_NO_PCAP") != "1"
    with open(log, "w") as lf:
        for cmd in steps:
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            lf.write(f"$ {cmd}\n{r.stdout}{r.stderr}\n")
            if r.returncode != 0:
                print(f"[캡처] 설정 실패, 캡처 건너뜀 (자세한 내용 {log.name})")
                return None
    if not keep_pcap:
        # 실시간 분석(live.py)은 mon0을 직접 읽으므로 미러만 있으면 된다. 큰 망은 pcap이 수백 MB라 저장하지 않는다
        print("[캡처] LAB_NO_PCAP=1: 미러만 설정하고 pcap은 저장하지 않음")
        return _NoPcap()
    lf = open(log, "a")
    proc = subprocess.Popen(["tcpdump", "-i", MON_PORT, "-w", str(pcap_path), "-U"],
                            stdout=lf, stderr=lf)
    time.sleep(1.0)  # tcpdump가 뜰 시간
    if proc.poll() is not None:  # 이미 죽었으면
        print(f"[캡처] tcpdump 시작 실패 (자세한 내용 {log.name})")
        return None
    return proc


class _NoPcap:
    """pcap 없이 미러만 쓸 때 stop_capture가 정리만 하도록 넘기는 빈 프로세스."""

    def terminate(self) -> None:
        pass

    def wait(self, timeout: float | None = None) -> int:
        return 0

    def kill(self) -> None:
        pass


def stop_capture(proc) -> None:
    import subprocess
    if proc is not None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
    if TOPO != "single":
        for sw in SWITCHES:
            subprocess.run(f"ovs-vsctl clear bridge {sw} mirrors", shell=True, capture_output=True)
        _clear_multi_capture()
        return
    subprocess.run(f"ovs-vsctl clear bridge {SWITCH} mirrors", shell=True,
                   capture_output=True)
    subprocess.run(f"ovs-vsctl --if-exists del-port {SWITCH} {MON_PORT}", shell=True,
                   capture_output=True)


def configure_network(net, procs: list) -> None:
    """게이트웨이 IP 포워딩, DNS 서버, 클라이언트 기본 경로 설정.

    dnsmasq는 popen으로 띄워 procs에 넣습니다. 그래야 종료 시 확실히 정리됩니다
    (`&`로 띄우면 net.stop() 뒤에도 살아남아 매 실험마다 쌓임).
    """
    gw = net.get(one("gateway").name)
    gw.cmd("sysctl -w net.ipv4.ip_forward=1")
    # *.lab.test 질의에 답하는 가벼운 DNS 서버
    procs.append(gw.popen(
        f"dnsmasq --no-daemon --listen-address={one('gateway').ip} "
        f"--no-resolv --bind-interfaces --address=/lab.test/{one('gateway').ip}",
        shell=True))
    for role in ("client", "attacker", "attacker_alt"):
        for h in by_role(role):
            net.get(h.name).cmd(f"ip route add default via {one('gateway').ip} || true")

    # 진짜 DHCP 서버: dhcp 호스트에서 dnsmasq(DHCP 전용, DNS 끔)를 띄움.
    # 풀(.100~.150)은 호스트 고정 IP(.1~.4, .253, .254)와 겹치지 않습니다.
    # 11주차 가짜 DHCP·DHCP 고갈 공격의 대상이 됩니다.
    dh = one("dhcp_server")
    procs.append(net.get(dh.name).popen(
        f"dnsmasq --no-daemon --port=0 --interface={dh.name}-eth0 --bind-interfaces "
        f"--dhcp-range={DHCP_POOL[0]},{DHCP_POOL[1]},255.255.255.0,5m "
        f"--dhcp-option=3,{one('gateway').ip} --dhcp-option=6,{one('gateway').ip} "
        f"--dhcp-authoritative --pid-file=/tmp/dnsmasq-dhcp.pid "
        f"--dhcp-leasefile=/tmp/dnsmasq-dhcp.leases",
        shell=True))


# 웹 가용성 측정 간격(초). 1초에 2번(0.5초)이면 한 서버로의 짧은 연결이 5초에 20개까지 쌓여
# 저속 SYN flood 규칙(5초 18개, 소수 포트)을 측정기 스스로 건드린다. 1.5초로 늦춰 공격의 피해만 재게 한다.
IMPACT_WEB_INTERVAL = 1.5


def start_impact_probes(net, scn: Scenario, run_dir: Path, procs: list) -> None:
    """LAB_IMPACT=1이면 정상 기기 쪽에서 피해를 잰다 (eval/impact.py)."""
    out = run_dir / "impact.ndjson"
    for name in ("h1", "h2"):
        procs.append(net.get(name).popen(
            f"{_child_env()}python3 -m env.traffic.impact_probe web --host {name} --out {out} "
            f"--target-ip {one('gateway').ip} --target-port {HTTP_PORT} --duration {scn.duration} "
            f"--interval {IMPACT_WEB_INTERVAL}",
            shell=True))


def start_join_probe(net, scn: Scenario, run_dir: Path, procs: list, delay: float = 5.0) -> None:
    """공격 시작 delay초 뒤 h3 포트에 새 기기 3대가 접속한다."""
    left = scn.attack_dur + scn.cooldown - delay - 1
    procs.append(net.get("h3").popen(
        f"sleep {delay}; {_child_env()}python3 -m env.traffic.impact_probe join --host h3 "
        f"--out {run_dir / 'impact.ndjson'} --devices 3 --duration {left}", shell=True))


def new_seed() -> int:
    """정상 트래픽 시드. 반복 실험이 같은 선택 순서를 되풀이하지 않게 실행마다 새로 뽑음."""
    return random.SystemRandom().randrange(1, 1_000_000)


def client_seed(seed: int, index: int) -> int:
    """실행 시드에서 클라이언트별 시드를 만듦 (--seed 로 같은 트래픽 선택을 재현)."""
    return seed * 10 + index


def write_meta(run_dir: Path, scn: Scenario, start_ts: float, end_ts: float,
               seed: int | None = None, event_start: float | None = None,
               postcheck: str | None = None) -> None:
    import json
    hosts = [{"name": h.name, "role": h.role, "mac": h.mac, "ip": h.ip,
              "sw": h.sw, "port": h.port} for h in HOSTS]
    meta = {
        "v": 1,
        "run_id": run_dir.name,
        "scenario": scn.name,
        "start_ts": start_ts,
        "end_ts": end_ts,
        "topology": (f"single switch {SWITCH}, {len(HOSTS)} hosts" if TOPO == "single"
                     else f"{len(SWITCHES)} switches {'+'.join(SWITCHES)}, {len(HOSTS)} hosts"),
        "hosts": hosts,
        "dhcp_servers": [h.mac for h in by_role("dhcp_server")],
        "notes": f"attack={scn.attack}, evasive={scn.evasive}"
                 + (f", seed={seed}" if seed is not None else "")
                 + (f", event_start={event_start:.3f}" if event_start is not None else "")
                 + (f", postcheck={postcheck}" if postcheck else "")
                 + (", enforce=0" if os.environ.get("SDN_ENFORCE") == "0" else ""),
    }
    (run_dir / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _run_attacks(net, attacks) -> list[tuple[float, float]]:
    """공격들을 동시에 시작하고 각각의 (시작, 끝) 시각을 돌려준다."""
    import threading
    spans: list = [None] * len(attacks)

    def one_attack(i: int, s: Scenario) -> None:
        cmd = (f"{_child_env()}python3 -m {s.module} --iface {s.attacker}-eth0 "
               f"--duration {s.attack_dur} " + " ".join(s.args))
        t0 = time.time()
        proc = net.get(s.attacker).popen(cmd, shell=True)
        _out, err = proc.communicate()
        spans[i] = (t0, time.time())
        if proc.returncode != 0:
            print(f"[run] 공격 스크립트 종료코드 {proc.returncode} ({s.attacker} {s.attack})")
            if err:
                print(err.decode(errors="replace")[:500])

    threads = [threading.Thread(target=one_attack, args=(i, s)) for i, s in enumerate(attacks)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return spans


# 공격 뒤에도 통신이 돼야 하는 정상 호스트 쌍 (스위치 안, 스위치 사이 모두)
INNOCENT_PAIRS = (("h1", "gw"), ("h2", "gw"), ("h3", "gw"), ("h2", "h3"), ("h1", "h2"))


def innocent_pairs() -> tuple[tuple[str, str], ...]:
    """확인할 정상 쌍. 큰 망이면 가장 아래 스위치의 PC끼리와 그 PC에서 게이트웨이까지도 본다."""
    extra = [h.name for h in HOSTS if h.name.startswith("c")]
    if TOPO != "large" or not extra:
        return INNOCENT_PAIRS
    leaf = {sw: next((n for n in extra if by_name(n).sw == sw), None) for sw in ("s5", "s7", "s9", "s10")}
    far = [(leaf["s5"], "gw"), (leaf["s10"], "gw"), (leaf["s5"], leaf["s10"]), (leaf["s7"], leaf["s9"])]
    return INNOCENT_PAIRS + tuple((a, b) for a, b in far if a and b)


def check_innocent(net) -> str:
    """차단이 정상 호스트나 스위치 간 연결을 끊지 않았는지 ping으로 확인. '성공/전체'."""
    ok = 0
    pairs = innocent_pairs()
    for a, b in pairs:
        p = net.get(a).popen(f"ping -c 3 -i 0.3 -W 1 {by_name(b).ip}", shell=True)
        p.communicate()
        good = p.returncode == 0
        ok += good
        if not good:
            print(f"[run] 정상 통신 실패: {a} → {b}")
    print(f"[run] 정상 통신 확인 {ok}/{len(pairs)}")
    return f"{ok}/{len(pairs)}"


def run_scenario(scn: Scenario, run_dir: Path, do_pcap: bool, seed: int) -> None:
    from functools import partial

    from mininet.net import Mininet
    from mininet.node import OVSController, OVSSwitch, RemoteController
    from mininet.clean import cleanup

    cleanup()  # 이전 잔여물 정리
    if TOPO != "single":
        _clear_multi_capture()
    if CONTROLLER == "remote":
        # OS-Ken(osken-manager)이 127.0.0.1:6653에서 대기 중이어야 함.
        # OS-Ken 예제 앱은 OpenFlow 1.3을 쓰므로 스위치도 OF1.3으로 맞춤.
        net = Mininet(topo=LanTopo(), controller=RemoteController,
                      switch=partial(OVSSwitch, protocols="OpenFlow13"),
                      autoSetMacs=False)
    else:
        net = Mininet(topo=LanTopo(), controller=OVSController, autoSetMacs=False)
    net.start()

    procs = []
    cap = None
    run_start = time.time()
    try:
        configure_network(net, procs)
        net.waitConnected(timeout=15)  # 컨트롤러(내장/OS-Ken)에 스위치가 붙을 때까지

        if do_pcap:
            cap = start_capture(net, run_dir / "capture.pcap")

        # 정상 트래픽 시작: 게이트웨이 서버 + 클라이언트들
        gw = net.get(one("gateway").name)
        procs.append(gw.popen(
            f"{_child_env()}python3 -m env.traffic.normal --role server "
            f"--duration {scn.duration} --http-port {HTTP_PORT}", shell=True))
        for i, h in enumerate(by_role("client")):
            node = net.get(h.name)
            procs.append(node.popen(
                f"{_child_env()}python3 -m env.traffic.normal --role client "
                f"--duration {scn.duration} --http-port {HTTP_PORT} "
                f"--seed {client_seed(seed, i)}",
                shell=True))

        impact = os.environ.get("LAB_IMPACT") == "1"
        if impact:
            start_impact_probes(net, scn, run_dir, procs)

        print(f"[run] 워밍업 {scn.warmup}초 (정상 트래픽만)")
        time.sleep(scn.warmup)

        # 공격 실행
        attacks = (scn, *scn.also)
        what = f"공격 시작: {scn.attack}" if scn.attack != "normal" else f"정상 대조 시작: {scn.name}"
        print(f"[run] {what} ({scn.attack_dur}초)")
        attack_start = time.time()
        if impact:
            start_join_probe(net, scn, run_dir, procs)
        spans = _run_attacks(net, attacks)

        # label 기록 (동시 공격이면 공격자마다 한 줄)
        with open(run_dir / "labels.jsonl", "w", encoding="utf-8") as fh:
            # 정상 대조(dhcp_join_*)는 공격이 없으므로 label을 비워 둔다.
            # 사건 시각은 meta.json notes의 event_start 로 남긴다.
            for n, (one_atk, (t_start, t_end)) in enumerate(zip(attacks, spans), 1):
                if one_atk.attack == "normal":
                    continue
                tgt = by_name(one_atk.target) if one_atk.target else None
                write(fh, make("label", ts=t_end, attack_id=f"a{n:02d}", attack=one_atk.attack,
                               start_ts=t_start, end_ts=t_end,
                               attacker=by_name(one_atk.attacker).endpoint(),
                               target=tgt.endpoint() if tgt else None,
                               evasive=one_atk.evasive, params=one_atk.params))

        postcheck = check_innocent(net) if TOPO != "single" else None
        print(f"[run] 쿨다운 {scn.cooldown}초")
        time.sleep(scn.cooldown)
        run_end = time.time()
        write_meta(run_dir, scn, run_start, run_end, seed,
                   event_start=attack_start if scn.attack == "normal" else None,
                   postcheck=postcheck)
    finally:
        stop_capture(cap)
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        net.stop()


def main() -> None:
    global CONTROLLER
    if os.geteuid() != 0:
        sys.exit("root 권한이 필요합니다: sudo python3 env/run.py ...")
    p = argparse.ArgumentParser(description="실험 1회 실행기")
    p.add_argument("scenario", help="시나리오 이름 (arp_spoof, mac_flood, ...)")
    p.add_argument("--no-pcap", action="store_true", help="패킷 캡처 생략")
    p.add_argument("--controller", choices=["ovs", "remote"], default="ovs",
                   help="ovs=내장 컨트롤러(기본), remote=OS-Ken(6633 포트)")
    p.add_argument("--outdir", default=str(ROOT / "data" / "runs"))
    p.add_argument("--seed", type=int, default=None,
                   help="정상 트래픽 시드 (생략하면 실행마다 새로 뽑아 meta.json notes에 기록)")
    a = p.parse_args()
    CONTROLLER = a.controller
    seed = a.seed if a.seed is not None else new_seed()

    scn = get(a.scenario)
    if scn.topo != TOPO:
        sys.exit(f"{scn.name}은 LAB_TOPO={scn.topo} 에서만 실행합니다 (지금 {TOPO})")
    run_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + scn.name
    run_dir = Path(a.outdir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    print(f"[run] 시나리오={scn.name} 시드={seed} 폴더={run_dir}")
    run_scenario(scn, run_dir, do_pcap=not a.no_pcap, seed=seed)
    print(f"[run] 완료. 검사: python3 common/records.py check {run_dir}")


CONTROLLER = "ovs"

if __name__ == "__main__":
    main()
