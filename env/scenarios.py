"""시나리오 정의 — 어떤 공격을, 누가, 어떤 설정으로.

run.py가 이 정의를 읽어서 (1) 공격 스크립트를 공격자 호스트에서 실행하고
(2) data-format.md의 label 기록을 만듭니다. label의 attacker/target/evasive/params가
여기서 나옵니다.

10주차 목표는 arp_spoof 와 mac_flood 입니다. 나머지 공격은 11주차에 채웁니다.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from env.hosts import GATEWAY_IP


@dataclass
class Scenario:
    name: str
    attack: str                      # data-format.md의 공격 종류
    attacker: str                    # 호스트 이름
    module: str                      # python -m 로 실행할 공격 모듈
    args: list[str]                  # 공격 스크립트 인자 (iface는 run.py가 채움)
    target: str | None = None        # 피해자 호스트 이름 (없으면 None)
    evasive: bool = False
    params: dict = field(default_factory=dict)
    warmup: float = 10.0             # 공격 전 정상 트래픽만 흐르는 시간(초)
    attack_dur: float = 30.0         # 공격 지속 시간(초)
    cooldown: float = 5.0            # 공격 후 정상 트래픽 시간(초)
    topo: str = "single"             # env.hosts.TOPO와 같아야 실행됨
    also: tuple = ()                 # 동시에 시작할 다른 공격 (Scenario)

    @property
    def duration(self) -> float:
        return self.warmup + self.attack_dur + self.cooldown


SCENARIOS: dict[str, Scenario] = {
    # ARP 스푸핑: h4가 게이트웨이(10.0.0.254)를 사칭, 피해자 h1
    "arp_spoof": Scenario(
        name="arp_spoof", attack="arp_spoof", attacker="h4", target="h1",
        module="env.attacks.arp_spoof",
        args=["--spoof-ip", GATEWAY_IP, "--victim-ip", "10.0.0.1", "--rate", "2"],
        params={"tool": "scapy", "rate_pps": 2, "spoofed_ip": GATEWAY_IP},
    ),
    # 느린 ARP 스푸핑(회피): 초당 0.2개로 아주 천천히 — 규칙 임계치를 피하려는 공격
    "arp_spoof_slow": Scenario(
        name="arp_spoof_slow", attack="arp_spoof", attacker="h4", target="h1",
        module="env.attacks.arp_spoof",
        args=["--spoof-ip", GATEWAY_IP, "--victim-ip", "10.0.0.1", "--rate", "0.2"],
        evasive=True, attack_dur=60.0,
        params={"tool": "scapy", "rate_pps": 0.2, "spoofed_ip": GATEWAY_IP, "evasion": "low-rate"},
    ),
    # MAC 플러딩: h4가 가짜 출발지 MAC을 대량 전송 (대상 없음)
    "mac_flood": Scenario(
        name="mac_flood", attack="mac_flood", attacker="h4", target=None,
        module="env.attacks.mac_flood",
        args=["--rate", "500"], attack_dur=20.0,
        params={"tool": "scapy", "rate_fps": 500},
    ),
    # DHCP 고갈: h4가 가짜 MAC으로 DISCOVER를 대량 전송해 dhcp 서버의 풀을 소진
    # (모듈 파일명은 dhcp_exhaust, data-format.md의 attack 값은 dhcp_starve)
    "dhcp_starve": Scenario(
        name="dhcp_starve", attack="dhcp_starve", attacker="h4", target="dhcp",
        module="env.attacks.dhcp_exhaust",
        args=["--rate", "20"], attack_dur=30.0,
        params={"tool": "scapy", "rate_pps": 20},
    ),
    # 가짜 DHCP 서버: h4가 정상 서버(dhcp)를 사칭해 OFFER/ACK로 자신을 게이트웨이로 안내
    "dhcp_rogue": Scenario(
        name="dhcp_rogue", attack="dhcp_rogue", attacker="h4", target="h1",
        module="env.attacks.dhcp_rogue",
        args=["--server-ip", "10.0.0.4", "--offer-ip", "10.0.0.200"],
        attack_dur=30.0,
        params={"tool": "scapy", "spoofed_server_ip": "10.0.0.4", "offer_ip": "10.0.0.200"},
    ),
    # nmap 포트 스캔: h4가 h1의 1~1000번 포트를 SYN 스캔
    "port_scan": Scenario(
        name="port_scan", attack="port_scan", attacker="h4", target="h1",
        module="env.attacks.port_scan",
        args=["--target-ip", "10.0.0.1", "--ports", "1-1000"], attack_dur=30.0,
        params={"tool": "nmap", "ports": "1-1000"},
    ),
    # 느린 포트 스캔(회피): -T1 타이밍, 포트 순서 섞음
    "port_scan_slow": Scenario(
        name="port_scan_slow", attack="port_scan", attacker="h4", target="h1",
        module="env.attacks.port_scan",
        args=["--target-ip", "10.0.0.1", "--ports", "1-200", "--no-nmap",
              "--evasive", "--interval", "0.5"],
        evasive=True, attack_dur=60.0,
        params={"tool": "scapy", "ports": "1-200", "interval_s": 0.5,
                "evasion": "slow-timing"},
    ),
    # SYN flood: h4가 가짜 출발지 IP로 h1의 80포트에 SYN을 대량 전송
    "syn_flood": Scenario(
        name="syn_flood", attack="syn_flood", attacker="h4", target="h1",
        module="env.attacks.syn_flood",
        args=["--target-ip", "10.0.0.1", "--target-port", "80", "--rate", "200"],
        attack_dur=20.0,
        params={"tool": "scapy", "rate_pps": 200, "target_port": 80},
    ),
    # 저속 SYN flood(회피): 초당 5개로 아주 천천히
    "syn_flood_slow": Scenario(
        name="syn_flood_slow", attack="syn_flood", attacker="h4", target="h1",
        module="env.attacks.syn_flood",
        args=["--target-ip", "10.0.0.1", "--target-port", "80", "--rate", "5"],
        evasive=True, attack_dur=60.0,
        params={"tool": "scapy", "rate_pps": 5, "target_port": 80, "evasion": "low-rate"},
    ),
    # 정상 트래픽에 섞은 공격(회피): h4가 보통 클라이언트처럼 웹/DNS/동영상/파일
    # 트래픽을 보내면서 그 사이에 느린 port_scan을 끼워 넣음
    "mixed_attack": Scenario(
        name="mixed_attack", attack="port_scan", attacker="h4", target="h1",
        module="env.attacks.mixed_attack",
        args=["--target-ip", "10.0.0.1", "--http-port", "8000",
              "--base", "port_scan", "--seed", "7"],
        evasive=True, attack_dur=60.0,
        params={"tool": "scapy", "base": "port_scan", "ports": "1-200",
                "evasion": "blended-with-normal"},
    ),
    # 정상 트래픽에 섞은 느린 ARP 스푸핑(회피)
    "mixed_arp_spoof": Scenario(
        name="mixed_arp_spoof", attack="arp_spoof", attacker="h4", target="h1",
        module="env.attacks.mixed_attack",
        args=["--target-ip", "10.0.0.1", "--http-port", "8000",
              "--base", "arp_spoof", "--seed", "7"],
        evasive=True, attack_dur=60.0,
        params={"tool": "scapy", "base": "arp_spoof", "rate_pps": 0.2,
                "spoofed_ip": GATEWAY_IP, "evasion": "blended-with-normal"},
    ),
    # 정상 트래픽에 섞은 저속 SYN flood(회피)
    "mixed_syn_flood": Scenario(
        name="mixed_syn_flood", attack="syn_flood", attacker="h4", target="h1",
        module="env.attacks.mixed_attack",
        args=["--target-ip", "10.0.0.1", "--http-port", "8000",
              "--base", "syn_flood", "--seed", "7"],
        evasive=True, attack_dur=60.0,
        params={"tool": "scapy", "base": "syn_flood", "rate_pps": 5,
                "target_port": 80, "evasion": "blended-with-normal"},
    ),
}

# 기본 시나리오 이름(통합 테스트의 기본 묶음). 아래 변형은 VARIANTS에 따로 모은다.
CORE = tuple(SCENARIOS)
VARIANTS: list[str] = []


def _variant(base: str, name: str, *, set_args: dict | None = None,
             drop_args: tuple = (), flags: tuple = (),
             params: dict | None = None, **fields) -> None:
    """기본 시나리오에서 속도·대상·포트 같은 값만 바꾼 변형을 등록한다.

    공격 모듈은 그대로 쓰고 인자(args)만 바꾸므로 label의 attack 종류는 늘지 않는다
    (data-format.md의 공격 목록 변경 없음). 같은 공격을 다른 조건에서도 잡는지 본다.
    """
    b = SCENARIOS[base]
    args = list(b.args)
    for flag in drop_args:            # 값이 붙는 옵션을 뺀다 (예: --victim-ip X)
        if flag in args:
            i = args.index(flag)
            del args[i:i + 2]
    for flag, val in (set_args or {}).items():
        if flag in args:
            args[args.index(flag) + 1] = str(val)
        else:
            args += [flag, str(val)]
    args += [f for f in flags if f not in args]   # 값 없는 옵션 (예: --gratuitous)
    SCENARIOS[name] = replace(
        b, name=name, args=args, params={**b.params, **(params or {})}, **fields)
    VARIANTS.append(name)


# ── ARP 스푸핑: 속도, 방식, 피해자 ──────────────────────────────
_variant("arp_spoof", "arp_spoof_mid", set_args={"--rate": 1},
         params={"rate_pps": 1}, attack_dur=30.0)
_variant("arp_spoof", "arp_spoof_fast", set_args={"--rate": 20},
         params={"rate_pps": 20}, attack_dur=20.0)
_variant("arp_spoof", "arp_spoof_gratuitous", flags=("--gratuitous",),
         params={"mode": "gratuitous"})
_variant("arp_spoof", "arp_spoof_broadcast", drop_args=("--victim-ip",),
         target=None, params={"mode": "no-victim"})
_variant("arp_spoof", "arp_spoof_h2", set_args={"--victim-ip": "10.0.0.2"}, target="h2")
# 공격 종료 뒤 LLM 해제 확인용. 기본 arp_spoof 쿨다운 5초는 그대로 둔다.
_variant("arp_spoof", "arp_spoof_unblock", cooldown=25.0,
         params={"cooldown_s": 25, "purpose": "llm_unblock_check"})
_variant("arp_spoof", "arp_spoof_h3", set_args={"--victim-ip": "10.0.0.3"}, target="h3")
_variant("arp_spoof", "arp_spoof_h5", attacker="h5",
         params={"attacker_host": "h5"})
_variant("arp_spoof_slow", "arp_spoof_slow_h2",
         set_args={"--victim-ip": "10.0.0.2"}, target="h2")

# ── MAC 플러딩: 속도 ───────────────────────────────────────────
# 회피: MAC마다 DISCOVER를 2개씩 보내 "한 번만 보낸 MAC" 기준을 피하는 DHCP 고갈
_variant("dhcp_starve", "dhcp_starve_eva2", set_args={"--per-mac": 2}, evasive=True, attack_dur=40.0,
         params={"evasion": "two-per-mac"})

_variant("mac_flood", "mac_flood_slow", set_args={"--rate": 20},
         params={"rate_fps": 20, "evasion": "low-rate"}, evasive=True, attack_dur=60.0)
_variant("mac_flood", "mac_flood_mid", set_args={"--rate": 100},
         params={"rate_fps": 100}, attack_dur=30.0)
_variant("mac_flood", "mac_flood_fast", set_args={"--rate": 2000},
         params={"rate_fps": 2000}, attack_dur=15.0)

# ── DHCP 고갈: 속도 ────────────────────────────────────────────
_variant("dhcp_starve", "dhcp_starve_slow", set_args={"--rate": 1},
         params={"rate_pps": 1, "evasion": "low-rate"}, evasive=True, attack_dur=60.0)
_variant("dhcp_starve", "dhcp_starve_mid", set_args={"--rate": 5},
         params={"rate_pps": 5})
_variant("dhcp_starve", "dhcp_starve_fast", set_args={"--rate": 100},
         params={"rate_pps": 100}, attack_dur=20.0)
_variant("dhcp_starve", "dhcp_starve_h5", attacker="h5",
         params={"attacker_host": "h5"})

# ── 가짜 DHCP 서버: OFFER 간격 ─────────────────────────────────
_variant("dhcp_rogue", "dhcp_rogue_slow", set_args={"--offer-interval": 10},
         params={"offer_interval": 10, "evasion": "low-rate"}, evasive=True,
         attack_dur=60.0)
_variant("dhcp_rogue", "dhcp_rogue_fast", set_args={"--offer-interval": 1},
         params={"offer_interval": 1})

# ── 포트 스캔: 범위, 대상 ──────────────────────────────────────
_variant("port_scan", "port_scan_narrow", set_args={"--ports": "1-100"},
         params={"ports": "1-100"}, attack_dur=20.0)
_variant("port_scan", "port_scan_wide", set_args={"--ports": "1-5000"},
         params={"ports": "1-5000"}, attack_dur=60.0)
_variant("port_scan", "port_scan_h2", set_args={"--target-ip": "10.0.0.2"}, target="h2")
_variant("port_scan", "port_scan_h3", set_args={"--target-ip": "10.0.0.3"}, target="h3")
_variant("port_scan_slow", "port_scan_slow_h2",
         set_args={"--target-ip": "10.0.0.2"}, target="h2")

# ── SYN flood: 속도, 대상, 포트 ────────────────────────────────
_variant("syn_flood", "syn_flood_mid", set_args={"--rate": 50},
         params={"rate_pps": 50})
_variant("syn_flood", "syn_flood_fast", set_args={"--rate": 1000},
         params={"rate_pps": 1000}, attack_dur=15.0)
_variant("syn_flood", "syn_flood_h2", set_args={"--target-ip": "10.0.0.2"}, target="h2")
_variant("syn_flood", "syn_flood_ssh", set_args={"--target-port": 22},
         params={"target_port": 22})
_variant("syn_flood_slow", "syn_flood_slow_h2",
         set_args={"--target-ip": "10.0.0.2"}, target="h2")

# ── 정상 트래픽에 섞은 공격: 대상, 배경 트래픽 시드 ───────────────
_variant("mixed_attack", "mixed_attack_h2",
         set_args={"--target-ip": "10.0.0.2", "--seed": 11}, target="h2")
_variant("mixed_attack", "mixed_attack_seed2", set_args={"--seed": 21})
_variant("mixed_arp_spoof", "mixed_arp_spoof_h2",
         set_args={"--target-ip": "10.0.0.2", "--seed": 11}, target="h2")
_variant("mixed_syn_flood", "mixed_syn_flood_h2",
         set_args={"--target-ip": "10.0.0.2", "--seed": 11}, target="h2")


# ── 웹 공격(제안서의 DNS·HTTP). AI 학습 데이터에는 없으므로 CORE·VARIANTS와 따로 둔다 ──
def _web(name: str, attack: str, target: str, args: list[str], dur: float,
         params: dict, evasive: bool = False) -> None:
    SCENARIOS[name] = Scenario(name=name, attack=attack, attacker="h4", target=target,
                               module=f"env.attacks.{attack}", args=args, attack_dur=dur,
                               params=params, evasive=evasive)
    WEB.append(name)


WEB: list[str] = []
_DNS = ["--victim-ip", "10.0.0.1", "--rate"]
_HTTP = ["--target-ip", GATEWAY_IP, "--target-port", "8000", "--rate"]
_web("dns_spoof", "dns_spoof", "h1", _DNS + ["10"], 30.0,
     {"tool": "scapy", "rate_pps": 10, "spoofed_ip": GATEWAY_IP, "mode": "blind"})
_web("dns_spoof_slow", "dns_spoof", "h1", _DNS + ["0.2"], 60.0,
     {"tool": "scapy", "rate_pps": 0.2, "spoofed_ip": GATEWAY_IP, "mode": "blind",
      "evasion": "low-rate"}, evasive=True)
_web("http_flood", "http_flood", "gw", _HTTP + ["50"], 20.0,
     {"tool": "socket", "rate_rps": 50, "target_port": 8000})
_web("http_flood_slow", "http_flood", "gw", _HTTP + ["4"], 60.0,
     {"tool": "socket", "rate_rps": 4, "target_port": 8000, "evasion": "low-rate"},
     evasive=True)


def get(name: str) -> Scenario:
    if name not in SCENARIOS:
        raise KeyError(f"없는 시나리오: {name}. 가능: {sorted(SCENARIOS)}")
    return SCENARIOS[name]

# ── 정상 대조: 한 포트에서 새 기기 N대가 동시에 DHCP 접속 (공격 아님) ─────────
# 경보·차단이 나오면 오탐이다. 학습·수집 목록(CORE, VARIANTS)에는 넣지 않는다.
DHCP_JOIN = (1, 3, 6, 10)
for _n_dev in DHCP_JOIN:
    SCENARIOS[f"dhcp_join_{_n_dev}"] = Scenario(
        name=f"dhcp_join_{_n_dev}", attack="normal", attacker="h2", target="dhcp",
        module="env.traffic.dhcp_join", args=["--devices", str(_n_dev)], attack_dur=30.0,
        params={"devices": _n_dev, "purpose": "false_positive_check"})

# 정상 대조 10분: 평소 트래픽에 새 기기 2대가 5분 안에 하나씩 접속한다. 오탐과 시스템 부하를 함께 잰다
SCENARIOS["normal_10min"] = Scenario(
    name="normal_10min", attack="normal", attacker="h2", target="dhcp", module="env.traffic.dhcp_join",
    args=["--devices", "2", "--spread", "300"], attack_dur=585.0,
    params={"devices": 2, "purpose": "false_positive_check"})

# ── 스위치 3대, 공격자 최대 2명 동시 (LAB_TOPO=multi) ────────────────────────
MULTI: list[str] = []


def _multi(name: str, first: str, second: str | None = None,
           second_target: str | None = None, second_args: dict | None = None) -> None:
    """first는 h4(s2), second는 h5(s3)가 같은 시각에 시작한다. 공격 설정은 기본 시나리오 그대로."""
    also = ()
    if second:
        b = SCENARIOS[second]
        args = list(b.args)
        for flag, val in (second_args or {}).items():
            args[args.index(flag) + 1] = val
        also = (replace(b, attacker="h5", target=second_target or b.target, args=args),)
    SCENARIOS[name] = replace(SCENARIOS[first], name=name, topo="multi", also=also, cooldown=10.0)
    MULTI.append(name)


_multi("multi_arp_spoof", "arp_spoof")
_multi("multi_two_arp", "arp_spoof", "arp_spoof", "h3", {"--victim-ip": "10.0.0.3"})
_multi("multi_two_flood", "mac_flood", "mac_flood")
_multi("multi_syn_dhcp", "syn_flood", "dhcp_starve")
_multi("multi_dns_http", "dns_spoof", "http_flood")
_multi("multi_dhcp_join_6", "dhcp_join_6")      # 정상 대조: 막으면 오탐

# ── 규모 확장: 스위치 10대(3단 트리), 정상 PC 43대 (LAB_TOPO=large) ─────────────
# 공격 설정은 기본 시나리오 그대로이고, 공격자 h4는 s2, 피해자 h1·게이트웨이는 s1에 있다.
LARGE: list[str] = []


def _large(name: str, base: str, **change) -> None:
    SCENARIOS[name] = replace(SCENARIOS[base], name=name, topo="large", cooldown=10.0, **change)
    LARGE.append(name)


for _base in ("arp_spoof", "mac_flood", "dhcp_starve", "dhcp_rogue", "port_scan", "syn_flood"):
    _large(f"large_{_base}", _base)
_large("large_two_arp", "arp_spoof",
       also=(replace(SCENARIOS["arp_spoof"], attacker="h5", target="h3",
                     args=["--spoof-ip", GATEWAY_IP, "--victim-ip", "10.0.0.3", "--rate", "2"]),))
# 정상 대조 5분: 정상 PC 43대의 평소 트래픽에 새 기기 2대가 2분 안에 접속한다. 오탐과 부하를 함께 잰다
_large("large_normal_5min", "normal_10min", attack_dur=285.0,
       args=["--devices", "2", "--spread", "120"])
