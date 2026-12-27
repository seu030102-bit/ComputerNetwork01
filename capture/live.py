"""실시간 스트리밍 캡처 → 특징 → 탐지기 전달 (P2, 12주차).

실험이 돌아가는 동안 캡처 포트(mon0)에서 패킷을 바로 읽어, 1초·5초 창이 끝날 때마다
특징 기록을 features_1s.jsonl / features_5s.jsonl 끝에 한 줄씩 붙입니다(data-format §5).
특징 계산은 오프라인 extract.py와 같은 코드(capture/features.py)입니다.

    # 터미널 1: 실시간 캡처 + 규칙 탐지 (실험보다 먼저 띄워 둠)
    sudo PYTHONPATH=$PWD python3 capture/live.py --auto --rules

    # 터미널 2: 실험 (run.py가 mon0과 실험 폴더를 만들면 live.py가 알아서 붙음)
    sudo python3 env/run.py arp_spoof

    # SDN 차단까지: 컨트롤러 inbox로도 경보를 보냄 (sdn/README.md 라이브 절차)
    sudo PYTHONPATH=$PWD python3 capture/live.py --auto --rules --inbox data/sdn/inbox.jsonl

옵션
  --auto           mon0이 생기길 기다렸다가, 그 뒤에 생긴 가장 새 실험 폴더에 기록.
                   mon0이 사라지면(실험 끝) 남은 창을 내보내고 종료.
  --run-dir DIR    기록할 폴더를 직접 지정 (--auto 대신)
  --iface IF       캡처할 인터페이스 (기본 mon0)
  --rules          특징이 나오는 즉시 P4 규칙(rules/detect.py)으로 판정 →
                   <실험 폴더>/alerts_rule.jsonl 에 경보 추가 (대시보드가 바로 읽음)
  --inbox FILE     경보를 SDN 컨트롤러 inbox에도 추가 (공격자 자동 차단)
  --lag SEC        창이 끝난 뒤 늦게 오는 패킷을 기다리는 시간 (기본 0.3초)
  --actions FILE   SDN actions.jsonl. 이미 block/pre_drop 된 대상(만료·unblock 전)의
                   반복 경보는 내지 않고 alerts_suppressed.jsonl 에만 남김 (13주차, capture/blocked.py).
                   탐지 전에 이미 막혔으면 첫 경보 1개만 기록(evidence.already_blocked, SDN엔 안 보냄).
                   --inbox를 주면 기본값은 inbox와 같은 폴더의 actions.jsonl. 끄려면 --no-suppress
  --clip           ☆ 경보마다 앞뒤 패킷을 <실험 폴더>/alert_pcaps/<alert_id>.pcap 으로 저장
                   (14주차, capture/clip.py). --pre / --post 초 (기본 5 / 5)

다른 탐지기(P3 AI 등)는 capture/follow.py 로 특징 파일을 실시간으로 읽으면 됩니다.
특징 기록의 extra.lag_ms = 창이 끝난 뒤 기록이 파일에 쓰이기까지 걸린 시간(ms).
"""

from __future__ import annotations

import argparse
import errno
import os
import signal
import socket
import struct
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from capture.blocked import BlockState  # noqa: E402
from llm.detect import queue_priority, suspicion_score, watched_target  # noqa: E402
from capture.clip import AlertClipper  # noqa: E402
from capture.features import (WINDOWS, FeatureAggregator, hosts_from_env,  # noqa: E402
                              legit_dhcp_from_env)
from common.records import write  # noqa: E402

RCVBUF = 64 * 1024 * 1024   # 캡처 소켓 수신 버퍼 64MB
SO_RCVBUFFORCE = 33         # root면 rmem_max 제한을 넘어 버퍼 설정 가능 (Linux)
SOL_PACKET, PACKET_STATISTICS = 263, 6
SO_TIMESTAMPNS = 35         # 커널 수신 시각(ns)을 보조 데이터로 받음
ETH_P_ALL = 0x0003
MAX_FRAME = 262144          # tcpdump 기본 snaplen과 같게 (GRO로 합쳐진 큰 프레임 포함)


def iface_exists(iface: str) -> bool:
    return Path(f"/sys/class/net/{iface}").exists()


def wait_for_iface(iface: str, stop: threading.Event) -> bool:
    shown = False
    while not stop.is_set():
        if iface_exists(iface):
            return True
        if not shown:
            print(f"[live] {iface} 기다리는 중 … (다른 터미널에서 sudo python3 env/run.py <시나리오>)",
                  flush=True)
            shown = True
        stop.wait(0.1)
    return False


def newest_run_dir(runs_dir: Path, since: float, timeout: float = 15.0) -> Path | None:
    """since 이후에 생긴 가장 새 실험 폴더."""
    end = time.time() + timeout
    while time.time() < end:
        cands = [d for d in runs_dir.glob("*/") if d.stat().st_mtime >= since - 2]
        if cands:
            return max(cands, key=lambda d: d.name)
        time.sleep(0.2)
    return None


class RuleBridge:
    """특징 기록을 받는 즉시 P4 규칙 탐지기 함수로 판정해 경보를 씀."""

    def __init__(self, run_dir: Path, inbox: Path | None,
                 blocked: BlockState | None = None, clipper: AlertClipper | None = None):
        from env.hosts import by_role
        from rules.detect import Deduper, SlowRuleState, _host_alert, _seg_alert
        self._host, self._seg = _host_alert, _seg_alert
        self.dedup = Deduper()
        self.slow_rule_state = SlowRuleState()
        self.legit_dhcp = {h.mac for h in by_role("dhcp_server")}
        self.legit_dns = {h.mac for h in by_role("gateway")}
        self.out = open(run_dir / "alerts_rule.jsonl", "a", encoding="utf-8")
        self.inbox = None
        if inbox is not None:
            inbox.parent.mkdir(parents=True, exist_ok=True)
            self.inbox = open(inbox, "a", encoding="utf-8")
        self.count = 0
        # 시험용: 여기 적은 공격의 규칙 경보를 내지 않는다. "아직 규칙이 없는 공격" 상황을 만들어 이상 알림을 확인할 때 쓴다
        self.off = set(filter(None, os.environ.get("RULES_OFF", "").split(",")))
        if self.off:
            print(f"[live] 시험: 규칙 경보 끔 {sorted(self.off)}", flush=True)
        self.blocked, self.clipper = blocked, clipper
        self.suppressed = 0
        self.emitted: set[tuple] = set()    # 경보를 이미 낸 (공격자 MAC|포트, 공격)
        self.sup_path = run_dir / "alerts_suppressed.jsonl"
        self.sup_out = None

    def feed(self, rec: dict) -> None:
        if rec["type"] == "feat_host":
            alert = self._host(rec, self.legit_dhcp, self.dedup, self.slow_rule_state,
                               self.legit_dns)
        else:
            alert = self._seg(rec, self.dedup)
        if not alert or alert["attack"] in self.off:
            return
        alert["ts"] = time.time()       # 실시간: 경보 시각 = 판정을 마친 시각 (data-format 2.4)
        atk = alert.get("attacker") or {}
        key = (atk.get("mac") or atk.get("port"), alert["attack"])
        to_sdn = True
        if self.blocked is not None:
            self.blocked.poll()
            why = self.blocked.why_suppressed(alert, alert["ts"])
            if why and key in self.emitted:
                # 이미 막힌 대상의 반복 경보 → 대시보드·SDN에 다시 보내지 않음
                if self.sup_out is None:
                    self.sup_out = open(self.sup_path, "a", encoding="utf-8")
                write(self.sup_out, {**alert, "evidence": {**alert.get("evidence", {}),
                                                           "suppressed_by": why}})
                self.suppressed += 1
                return
            if why:
                # 탐지보다 차단이 먼저였던 경우: 공격 사실은 대시보드·평가에 남겨야 하므로
                # 첫 경보는 기록한다. 완전 차단(block)이면 SDN으로 안 보내지만, pre_drop은
                # ARP만 버리므로 첫 경보는 SDN으로 보내 사후 차단(block)까지 이어지게 한다.
                alert["evidence"] = {**alert.get("evidence", {}), "already_blocked": why}
                to_sdn = why.startswith("pre_drop")
        self.emitted.add(key)
        write(self.out, alert)
        if self.inbox is not None and to_sdn:
            write(self.inbox, alert)
        self.count += 1
        if self.clipper is not None:
            self.clipper.on_alert(alert)
        print(f"[live] 🚨 경보 {alert['attack']}: {alert['summary']} "
              f"(창 끝 후 {(alert['ts'] - rec['ts']) * 1000:.0f}ms)", flush=True)

    def close(self) -> None:
        self.out.close()
        if self.sup_out is not None:
            self.sup_out.close()
        if self.inbox is not None:
            self.inbox.close()


class LlmBridge:
    """특징을 큐에 넣고, 별도 스레드에서 LLM이 판정·차단·해제를 결정한다."""

    def __init__(self, run_dir: Path, inbox: Path | None,
                 blocked: BlockState | None = None, clipper: AlertClipper | None = None):
        from llm.detect import LlmDetector
        from llm.release import ReleaseGuard
        self.detector = LlmDetector()
        self.release = ReleaseGuard()       # 해제는 LLM 판단 + 최근 특징으로 이중 확인
        self.refused = 0    # LLM이 해제를 요청했지만 거부한 수
        self.held = 0       # 아직 해제할 수 없어 LLM에 묻지 않은 창 수
        self.out = open(run_dir / "alerts_llm.jsonl", "a", encoding="utf-8")
        self.inbox = None
        if inbox is not None:
            inbox.parent.mkdir(parents=True, exist_ok=True)
            self.inbox = open(inbox, "a", encoding="utf-8")
        self.count = 0
        self.blocked, self.clipper = blocked, clipper
        self.suppressed = 0
        self.emitted: set[tuple] = set()
        self.sup_path = run_dir / "alerts_suppressed.jsonl"
        self.sup_out = None
        self._q: list[tuple[int, int, dict]] = []
        self._seq = 0
        self._cv = threading.Condition()
        self._stop = False
        self._worker = threading.Thread(target=self._loop, daemon=True)
        self._worker.start()

    def feed(self, rec: dict) -> None:
        self.release.observe(rec)       # LLM 대기열과 무관하게 모든 창을 바로 반영
        rec = self.detector.remember(rec)
        watched = False
        if self.blocked is not None:
            self.blocked.poll()
            macs, ports = self.blocked.watched(time.time())
            self.release.note_blocked(macs, ports, time.time())
            watched = watched_target(rec, macs, ports)
        with self._cv:
            self._seq += 1
            # 높은 점수 창을 먼저 본다. 같은 점수면 먼저 들어온 창을 본다.
            # 차단된 대상의 조용한 창은 회복·해제 판단을 위해 잡음 창보다 앞에 둔다.
            self._q.append((-queue_priority(rec, watched), self._seq, rec))
            self._q.sort()
            self._cv.notify()

    def _loop(self) -> None:
        while True:
            with self._cv:
                while not self._q and not self._stop:
                    self._cv.wait(0.2)
                if not self._q and self._stop:
                    return
                if self._q[0][0] < 0 and not self.detector.limiter.ready(time.time()):
                    if self._stop:
                        return          # 실험이 끝났다. 한도가 풀리기를 기다리지 않는다
                    self._cv.wait(0.2)  # 기다리는 동안 더 의심스러운 창이 오면 그것부터 본다
                    continue
                _score, _seq, rec = self._q.pop(0)
            try:
                self._handle(rec)
            except Exception as exc:  # noqa: BLE001
                print(f"[live] LLM 판정 오류: {exc!r}", flush=True)

    def _handle(self, rec: dict) -> None:
        watch_macs: set[str] = set()
        watch_ports: set[int] = set()
        if self.blocked is not None:
            self.blocked.poll()
            watch_macs, watch_ports = self.blocked.watched(time.time())
        if suspicion_score(rec) == 0 and watched_target(rec, watch_macs, watch_ports):
            # 해제 여부만 묻는 창. 어차피 해제할 수 없는 때라면 LLM을 부르지 않는다(호출 한도 절약).
            host = rec.get("host") or {}
            tgt = {"mac": host.get("mac"),
                   "port": host.get("port") if host else rec.get("port")}
            if self.release.why_refused(tgt, rec, time.time()):
                self.held += 1
                return
        got = self.detector.feed(rec, watch_macs=watch_macs, watch_ports=watch_ports)
        brief = got.get("brief") or ""
        if got.get("source") not in (None, "skip"):
            print(f"[live] LLM 창 {brief} source={got.get('source')}", flush=True)
        if got.get("unblock") and self.inbox is not None:
            ub = got["unblock"]
            mac = (ub.get("mac") or "").lower()
            port = ub.get("port")
            still_attack = suspicion_score(rec) > 0
            blocked_now = ((mac and mac in watch_macs)
                           or (port is not None and int(port) in watch_ports))
            if still_attack:
                print(f"[live] LLM 해제 거부: 공격 신호가 남은 창 {brief}", flush=True)
                return
            if not blocked_now:
                print(f"[live] LLM 해제 거부: 차단되지 않은 대상 {brief}", flush=True)
                return
            why = self.release.why_refused(ub, rec, time.time())
            if why:
                self.refused += 1
                print(f"[live] LLM 해제 거부: {why} {brief}", flush=True)
                return
            write(self.inbox, ub)
            print(f"[live] LLM 해제 요청 {ub} blocked={blocked_now}", flush=True)
            return
        alert = got.get("alert")
        if not alert:
            return
        alert["ts"] = time.time()
        atk = alert.get("attacker") or {}
        key = (atk.get("mac") or atk.get("port"), alert["attack"])
        to_sdn = True
        if self.blocked is not None:
            self.blocked.poll()
            why = self.blocked.why_suppressed(alert, alert["ts"])
            if why and key in self.emitted:
                if self.sup_out is None:
                    self.sup_out = open(self.sup_path, "a", encoding="utf-8")
                write(self.sup_out, {**alert, "evidence": {**alert.get("evidence", {}),
                                                           "suppressed_by": why}})
                self.suppressed += 1
                return
            if why:
                alert["evidence"] = {**alert.get("evidence", {}), "already_blocked": why}
                to_sdn = why.startswith("pre_drop")
        self.emitted.add(key)
        write(self.out, alert)
        if self.inbox is not None and to_sdn:
            write(self.inbox, alert)
        self.count += 1
        if self.clipper is not None:
            self.clipper.on_alert(alert)
        tag = "규칙 대체" if got.get("fallback") else "LLM"
        print(f"[live] 🚨 {tag} 경보 {alert['attack']}: {alert['summary']}", flush=True)

    def close(self) -> None:
        with self._cv:
            self._stop = True
            self._cv.notify()
        self._worker.join(timeout=90)
        self.out.close()
        if self.sup_out is not None:
            self.sup_out.close()
        if self.inbox is not None:
            self.inbox.close()


class LiveCapture:
    def __init__(self, iface: str, run_dir: Path, lag: float, bridge: RuleBridge | None,
                 clipper: AlertClipper | None = None):
        mac2port, mac2ip = hosts_from_env()
        self.agg = FeatureAggregator(mac2port, mac2ip, legit_dhcp=legit_dhcp_from_env())
        self.clipper = clipper
        self.iface, self.run_dir, self.lag, self.bridge = iface, run_dir, lag, bridge
        self.lock = threading.Lock()
        self.files = {w: open(run_dir / f"features_{w}s.jsonl", "w", encoding="utf-8")
                      for w in WINDOWS}
        self.records = 0
        self.lags: list[float] = []

    def on_packet(self, ts: float, data: bytes) -> None:
        with self.lock:
            self.agg.add_raw(ts, data)
            if self.clipper is not None:
                self.clipper.add(ts, data)

    def write_clips(self, force: bool = False) -> None:
        if self.clipper is None:
            return
        with self.lock:
            ready = self.clipper.due(time.time(), force=force)
        for line in self.clipper.write(ready):      # 파일 쓰기는 락 밖에서
            print(f"[live] 📦 {line['file']} (패킷 {line['packets']})", flush=True)

    def emit(self, upto_ts: float | None) -> None:
        with self.lock:
            out = self.agg.flush(upto_ts)
        now = time.time()
        for w in WINDOWS:
            hosts, segs = out[w]
            for rec in hosts + segs:
                lag_ms = round((now - rec["ts"]) * 1000, 1)
                rec["extra"]["lag_ms"] = lag_ms
                write(self.files[w], rec)
                self.records += 1
                if upto_ts is not None:      # 마지막 정리분은 지연 통계에서 뺌
                    self.lags.append(lag_ms)
                if self.bridge is not None:
                    self.bridge.feed(rec)

    def _open_socket(self) -> socket.socket:
        """AF_PACKET 원시 소켓 (scapy 스니퍼 대신, 13주차).

        - 수신 버퍼 64MB: 순간적으로 몰리는 패킷을 커널이 버리지 않게
        - SO_TIMESTAMPNS: 패킷 시각 = 커널이 받은 시각 (처리가 밀려도 창 배정이 정확)
        """
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock.bind((self.iface, 0))
        try:
            sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, RCVBUF)
        except OSError:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RCVBUF)
        sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        sock.settimeout(0.2)
        self.sock = sock
        return sock

    def _reader(self, stop: threading.Event) -> None:
        """소켓 → on_packet. 인터페이스가 사라지면(OSError) 끝."""
        sock, anc = self.sock, socket.CMSG_SPACE(16)
        while not stop.is_set():
            try:
                data, ancdata, _flags, _addr = sock.recvmsg(MAX_FRAME, anc)
            except socket.timeout:
                continue
            except OSError as exc:
                # mon0은 만들어진 뒤에 켜진다(env/run.py). 켜지기 전에 붙으면 커널이 ENETDOWN을 한 번
                # 돌려주는데, 소켓은 살아 있어 인터페이스가 켜지면 그대로 받는다. 여기서 끝내면
                # 실험 내내 패킷 0개가 된다. 정말 사라진 경우는 run()이 iface_exists로 끝낸다.
                if exc.errno == errno.ENETDOWN and iface_exists(self.iface):
                    time.sleep(0.02)
                    continue
                break
            ts = None
            for level, typ, cdata in ancdata:
                if level == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS and len(cdata) >= 16:
                    sec, nsec = struct.unpack("qq", cdata[:16])
                    ts = (sec * 1_000_000_000 + nsec) / 1_000_000_000
            self.on_packet(time.time() if ts is None else ts, data)

    def kernel_stats(self) -> tuple[int, int] | None:
        """(커널이 넘겨준 패킷, 버퍼가 차서 버린 패킷) — 마지막 조회 이후 누적."""
        try:
            raw = self.sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
        except OSError:
            return None
        got, drops = struct.unpack("II", raw)
        self.k_packets += got
        self.k_drops += drops
        return self.k_packets, self.k_drops

    def run(self, stop: threading.Event, stop_when_iface_gone: bool) -> None:
        self.k_packets = self.k_drops = 0
        self._open_socket()
        rstop = threading.Event()
        reader = threading.Thread(target=self._reader, args=(rstop,), daemon=True)
        reader.start()
        print(f"[live] 캡처 시작: {self.iface} → {self.run_dir}", flush=True)
        last_stat = time.time()
        try:
            while not stop.is_set():
                stop.wait(0.1)
                self.emit(time.time() - self.lag)
                self.write_clips()
                self.kernel_stats()
                if stop_when_iface_gone and not iface_exists(self.iface):
                    print(f"[live] {self.iface} 사라짐 → 실험 종료로 보고 마무리", flush=True)
                    break
                if time.time() - last_stat >= 5:
                    last_stat = time.time()
                    print(f"[live] 패킷 {self.agg.packets} · 특징 {self.records}줄"
                          + (f" · 경보 {self.bridge.count}" if self.bridge else ""), flush=True)
        finally:
            self.kernel_stats()
            rstop.set()
            reader.join(2)
            self.sock.close()
            self.emit(None)     # 남은 창 전부
            self.write_clips(force=True)
            for fh in self.files.values():
                fh.close()

    def summary(self) -> str:
        lags = sorted(self.lags)
        lag_txt = "없음"
        if lags:
            p95 = lags[min(len(lags) - 1, int(len(lags) * 0.95))]
            lag_txt = f"중앙값 {lags[len(lags) // 2]:.0f}ms, 95% {p95:.0f}ms, 최대 {lags[-1]:.0f}ms"
        return (f"패킷 {self.agg.packets}개, 커널 버퍼에서 버려진 패킷 {self.k_drops}개, "
                f"늦게 와서 버린 패킷 {self.agg.late}개, "
                f"특징 {self.records}줄, 기록 지연 {lag_txt}")


def _give_back_to_user(paths: list[Path]) -> None:
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not uid:
        return
    for p in paths:
        try:
            os.chown(p, int(uid), int(gid or uid))
        except OSError:
            pass


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="실시간 캡처 → 특징 → 탐지기 (P2)")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--auto", action="store_true", help="mon0과 새 실험 폴더를 기다렸다가 붙음")
    g.add_argument("--run-dir", help="기록할 실험 폴더")
    p.add_argument("--iface", default="mon0")
    p.add_argument("--runs-dir", default=str(ROOT / "data" / "runs"))
    p.add_argument("--rules", action="store_true", help="P4 규칙으로 실시간 판정")
    p.add_argument("--llm", action="store_true", help="LLM으로 실시간 판정·차단·해제")
    p.add_argument("--inbox", default=None, help="경보를 SDN inbox에도 추가")
    p.add_argument("--lag", type=float, default=0.3)
    p.add_argument("--actions", default=None,
                   help="SDN actions.jsonl (이미 막힌 대상 경보 억제). 기본: --inbox 옆 actions.jsonl")
    p.add_argument("--no-suppress", action="store_true", help="차단된 대상 경보 억제 끄기")
    p.add_argument("--clip", action="store_true", help="☆ 경보 앞뒤 패킷 pcap 저장")
    p.add_argument("--pre", type=float, default=5.0, help="--clip: 경보 근거 창 앞 몇 초")
    p.add_argument("--post", type=float, default=5.0, help="--clip: 경보 뒤 몇 초")
    a = p.parse_args()
    if a.rules and a.llm:
        p.error("--rules 와 --llm 은 같이 쓸 수 없습니다")
    detect_on = a.rules or a.llm
    if a.inbox and not detect_on:
        p.error("--inbox 는 --rules 또는 --llm 과 함께 쓰세요")
    if (a.actions or a.clip) and not detect_on:
        p.error("--actions / --clip 은 --rules 또는 --llm 과 함께 쓰세요")
    actions = a.actions or (str(Path(a.inbox).parent / "actions.jsonl") if a.inbox else None)
    if a.no_suppress:
        actions = None
    if os.geteuid() != 0:
        sys.exit("root 권한이 필요합니다: sudo PYTHONPATH=$PWD python3 capture/live.py ...")

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    started = time.time()
    if not wait_for_iface(a.iface, stop):
        return 1
    if a.auto:
        run_dir = newest_run_dir(Path(a.runs_dir), started)
        if run_dir is None:
            sys.exit(f"[live] {a.runs_dir} 에 새 실험 폴더가 안 생김")
    else:
        run_dir = Path(a.run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)

    blocked = BlockState(Path(actions), since=started) if actions else None
    clipper = AlertClipper(run_dir, pre=a.pre, post=a.post) if a.clip else None
    inbox = Path(a.inbox) if a.inbox else None
    if a.llm:
        bridge = LlmBridge(run_dir, inbox, blocked, clipper)
        print("[live] LLM 탐지 모드 (실패 시 규칙 대체)", flush=True)
    elif a.rules:
        bridge = RuleBridge(run_dir, inbox, blocked, clipper)
    else:
        bridge = None
    if blocked is not None:
        print(f"[live] 차단된 대상 경보 억제: {actions}", flush=True)
    cap = LiveCapture(a.iface, run_dir, a.lag, bridge, clipper)
    try:
        cap.run(stop, stop_when_iface_gone=True)
    finally:
        if bridge is not None:
            bridge.close()
        _give_back_to_user([run_dir / f"features_{w}s.jsonl" for w in WINDOWS]
                           + [run_dir / "alerts_rule.jsonl", run_dir / "alerts_llm.jsonl",
                              run_dir / "alerts_suppressed.jsonl"]
                           + ([run_dir / "alert_pcaps"] + list((run_dir / "alert_pcaps").glob("*"))
                              if clipper else [])
                           + ([Path(a.inbox)] if a.inbox else []))
    tail = ""
    if bridge:
        tail += f", 경보 {bridge.count}개"
        if blocked is not None:
            tail += f" (이미 차단돼 억제 {bridge.suppressed}개)"
        if a.llm:
            tail += f", LLM 해제 거부 {bridge.refused}건·보류한 창 {bridge.held}개"
        if clipper is not None:
            tail += f", 경보 pcap {len(clipper.written)}개"
    print(f"[live] 끝: {cap.summary()}{tail}")
    if cap.agg.packets == 0:
        # 탐지 실패와 구분되도록 실패로 끝냄 (run_demo.sh가 이 코드를 보고 멈춤)
        print("[live] 캡처 실패: 패킷을 하나도 받지 못함. 이 실험은 탐지 평가에 쓰지 마세요.")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
