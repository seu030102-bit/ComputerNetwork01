"""공격 비교 관제 화면 (P5, 14주차 발표용).

실험 폴더 여러 개(기본 4개)를 한 화면에 2×2로 나란히 놓고, 같은 시간축으로 함께 재생하는
HTML 한 장을 만듭니다. 각 칸은 같은 가상 LAN(스위치 1대 + 호스트 6대)이 서로 다른 공격을
받았을 때 무슨 일이 일어나고 탐지기·SDN이 어떻게 반응했는지를 그림으로 보여줍니다.

- 망 그림: 호스트마다 그 초의 패킷량만큼 연결선이 굵어지고, 공격 중에는 공격 모양
  (ARP 사칭 화살표, 가짜 MAC으로 차오르는 스위치 표, DHCP 주소 풀 소진, SYN 몰림 등)이 나타남
- 상태: 경보가 나면 칸 테두리가 빨갛게 바뀌고 탐지기별(규칙/AI/혼합) 탐지 시각과 근거를 표시,
  차단 기록(actions.jsonl)이 있으면 공격자 포트에 ⛔
- 아래 작은 그래프: 그 공격의 핵심 지표, 정답 공격 구간(음영), 경보 시점(점선), 재생 위치
- 발표 영상용 한 칸 모드: 위쪽 "보기" 버튼, 칸 제목 클릭, 숫자키 1~4, 또는 주소 끝에 #2 처럼 붙여 열기.
  한 칸만 크게 보이고 그 실험 길이에 맞춰 처음부터 재생됨(0 = 전체 2×2로 복귀)

숫자를 만들어 내지 않고 실험 폴더의 meta / labels / features_1s / alerts_* / actions 기록만
그대로 다시 보여줍니다. 외부 라이브러리 없이 파일 하나로 열립니다(발표 때 Mininet 불필요).

    python3 eval/showcase.py data/runs/<정상> data/runs/<arp> data/runs/<mac> data/runs/<회피>
    python3 eval/showcase.py ... --out eval/results/w14/showcase.html --title "14주차 비교"
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import read  # noqa: E402

ALERT_FILES = ("alerts.jsonl", "alerts_rule.jsonl", "alerts_ai.jsonl", "alerts_hybrid.jsonl")

ATTACK_KO = {
    "arp_spoof": "ARP 스푸핑", "mac_flood": "MAC 플러딩", "dhcp_starve": "DHCP 고갈",
    "dhcp_rogue": "가짜 DHCP 서버", "port_scan": "포트 스캔", "syn_flood": "SYN flood",
    "dns_spoof": "DNS 스푸핑", None: "정상 트래픽",
}
# 회피(느린·섞은) 변형: meta.scenario 기준 제목·설명
SCENARIO_KO = {
    "arp_spoof_slow": ("ARP 스푸핑 (느린 회피)", "같은 ARP 사칭을 아주 천천히 보내 규칙 임계치 아래로 숨으려 함."),
    "mac_flood_slow": ("MAC 플러딩 (느린 회피)", "가짜 MAC을 1초에 몇 개씩만 흘려 규칙 임계치(초당 새 MAC 수) 아래로 숨음."),
    "dhcp_starve_slow": ("DHCP 고갈 (느린 회피)", "가짜 DHCP 요청을 천천히 보내 규칙 임계치 아래로 숨으며 주소 풀을 갉아먹음."),
    "port_scan_slow": ("포트 스캔 (느린 회피)", "포트를 아주 띄엄띄엄 두드려 규칙 임계치 아래로 숨음."),
    "syn_flood_slow": ("SYN flood (저속)", "SYN을 낮은 속도로 보내 규칙 임계치에 걸리지 않으려 함."),
    "mixed_attack": ("정상 트래픽에 섞은 스캔 (회피)", "웹·DNS·영상 같은 정상 트래픽 사이에 느린 포트 스캔을 숨김."),
    "mixed_arp_spoof": ("정상 트래픽에 섞은 ARP 스푸핑", "정상 트래픽 사이에 ARP 사칭을 숨김."),
    "mixed_syn_flood": ("정상 트래픽에 섞은 SYN flood", "정상 트래픽 사이에 SYN flood를 숨김."),
}
STORY = {
    None: "공격 없이 웹·DNS·영상·파일 전송만 흐름. 경보가 뜨지 않아야 정상(오탐 0).",
    "arp_spoof": "h4가 게이트웨이 IP를 자기 MAC으로 사칭하는 ARP 응답을 계속 보냄 → 중간자 공격.",
    "mac_flood": "h4가 가짜 MAC 수백 개로 스위치 표를 채움 → 스위치가 모든 포트로 뿌리게 만듦.",
    "dhcp_starve": "h4가 가짜 MAC으로 DHCP 요청을 쏟아내 주소 풀을 바닥냄 → 새 PC가 주소를 못 받음.",
    "dhcp_rogue": "h4가 가짜 DHCP 서버로 OFFER를 뿌려 피해자의 게이트웨이·DNS를 바꾸려 함.",
    "syn_flood": "h4가 h1의 80번 포트로 SYN만 대량으로 보냄 → 연결 자원 고갈.",
    "port_scan": "h4가 h1의 열린 포트를 순서대로 두드려 봄 → 공격 준비 단계.",
}
# 공격별 핵심 지표: (기록 종류, 필드, 표시 이름, 누적 게이지 이름, 게이지 최대)
INDICATOR = {
    None: ("feat_host", "pkts", "전체 패킷/초", None, None),
    "arp_spoof": ("feat_host", "arp_rep_unsolicited", "요청 없는 ARP 응답/초", None, None),
    "mac_flood": ("feat_seg", "new_src_macs", "새 출발지 MAC/초", "스위치 MAC 표에 쌓인 가짜 MAC", 1024),
    "dhcp_starve": ("feat_seg", "dhcp_discover", "DHCP DISCOVER/초", "주소 풀(51개) 요청량", 51),
    "dhcp_rogue": ("feat_host", "dhcp_offer", "가짜 DHCP OFFER/초", None, None),
    "syn_flood": ("feat_host", "tcp_syn", "SYN/초", None, None),
    "port_scan": ("feat_host", "dst_ports", "두드린 포트 수/초", None, None),
}
LAYOUT = {  # 망 그림 좌표 (viewBox 360×210)
    "client": [(64, 34), (180, 26), (296, 34)],
    "attacker": [(56, 168)],
    "gateway": [(180, 186)],
    "dhcp_server": [(304, 168)],
}
SWITCH = (180, 104)


def _load(run_dir: Path, name: str) -> list:
    f = run_dir / name
    return list(read(f)) if f.exists() else []


def _place(hosts: list) -> list:
    used: dict[str, int] = {}
    out = []
    for h in hosts:
        role = h.get("role", "client")
        slots = LAYOUT.get(role, LAYOUT["client"])
        i = used.get(role, 0)
        used[role] = i + 1
        x, y = slots[i % len(slots)]
        if i >= len(slots):
            x += 24 * (i // len(slots))
        out.append({"name": h["name"], "role": role, "mac": h.get("mac"),
                    "port": h.get("port"), "x": x, "y": y})
    return out


def build_panel(run_dir: Path, clip: float | None = None) -> dict:
    meta = json.loads((run_dir / "meta.json").read_text(encoding="utf-8"))
    labels = _load(run_dir, "labels.jsonl")
    feats = _load(run_dir, "features_1s.jsonl")
    alerts = []
    for n in ALERT_FILES:
        alerts += _load(run_dir, n)
    actions = _load(run_dir, "actions.jsonl")

    t0 = float(meta.get("start_ts") or (feats[0]["ts"] if feats else 0))
    full_dur = float(meta.get("end_ts", t0) - t0) if meta.get("end_ts") else (
        (feats[-1]["ts"] - t0) if feats else 0)
    dur = min(full_dur, clip) if clip else full_dur
    n = int(dur) + 1
    attack = labels[0]["attack"] if labels else None
    lab = labels[0] if labels else None
    hosts = _place(meta.get("hosts", []))
    by_mac = {h["mac"]: h["name"] for h in hosts}
    by_port = {h["port"]: h["name"] for h in hosts}
    atk_mac = (lab or {}).get("attacker", {}).get("mac") if lab else None
    atk_port = (lab or {}).get("attacker", {}).get("port") if lab else None

    def sec(ts):
        return int(ts - t0)

    pkts = {h["name"]: [0] * n for h in hosts}
    ind_kind, ind_field, ind_label, gauge_label, gauge_max = INDICATOR.get(attack, INDICATOR[None])
    ind = [0.0] * n
    for f in feats:
        i = sec(f["ts"])
        if not 0 <= i < n:
            continue
        if f.get("type") == "feat_host":
            name = by_mac.get((f.get("host") or {}).get("mac"))
            if name:
                pkts[name][i] += f.get("pkts", 0)
        if f.get("type") != ind_kind:
            continue
        v = f.get(ind_field) or 0
        if attack is None:
            ind[i] += v
        elif ind_kind == "feat_host":
            if (f.get("host") or {}).get("mac") == atk_mac:
                ind[i] += v
        else:  # feat_seg: 공격자 포트 또는 포트 미상(가짜 MAC) 구간
            if f.get("port") in (atk_port, None):
                ind[i] += v
    gauge = None
    if gauge_label:
        acc, vals = 0.0, []
        for v in ind:
            acc += v
            vals.append(round(min(acc, gauge_max * 4), 1))
        gauge = {"label": gauge_label, "max": gauge_max, "vals": vals}

    def who(ep):
        ep = ep or {}
        name = by_mac.get(ep.get("mac")) or by_port.get(ep.get("port"))
        return name or "공격자 특정 불가(가짜 MAC)"

    al = [{"t": round(a["ts"] - t0, 2), "det": a.get("detector", "rule"),
           "attack": a.get("attack"), "who": who(a.get("attacker")),
           "summary": a.get("summary", "")} for a in sorted(alerts, key=lambda a: a["ts"])]
    acts = [{"t": round(x["ts"] - t0, 2), "action": x.get("action"), "who": who(x.get("target")),
             "ok": x.get("ok", True)} for x in sorted(actions, key=lambda x: x["ts"])]

    arrow = None
    if lab:
        tgt = (lab.get("target") or {}).get("mac")
        params = lab.get("params") or {}
        if attack == "arp_spoof":
            spoofed = params.get("spoofed_ip")
            gw = next((h["name"] for h in meta.get("hosts", []) if h.get("ip") == spoofed), "gw")
            arrow = {"from": "h4" if "h4" in pkts else by_mac.get(atk_mac), "to": [by_mac.get(tgt, "h1")],
                     "label": f"h4: 내가 {gw}"}
        elif attack == "dhcp_rogue":
            arrow = {"from": by_mac.get(atk_mac), "to": [h["name"] for h in hosts if h["role"] == "client"],
                     "label": "가짜 OFFER"}
        elif attack in ("syn_flood", "port_scan"):
            arrow = {"from": by_mac.get(atk_mac), "to": [by_mac.get(tgt, "h1")],
                     "label": "SYN" if attack == "syn_flood" else "포트 두드리기"}
        elif attack == "dhcp_starve":
            arrow = {"from": by_mac.get(atk_mac), "to": [by_mac.get(tgt, "dhcp")], "label": "DISCOVER"}
        elif attack == "mac_flood":
            arrow = {"from": by_mac.get(atk_mac), "to": ["__switch__"], "label": "가짜 MAC"}

    full_alerts = len(alerts)
    return {
        "run": run_dir.name, "attack": attack, "scenario": meta.get("scenario"),
        "title": SCENARIO_KO.get(meta.get("scenario"), (ATTACK_KO.get(attack, attack),))[0],
        "story": (SCENARIO_KO.get(meta.get("scenario")) or (None, STORY.get(attack, "")))[1], "dur": round(dur, 1), "full_dur": round(full_dur, 1),
        "hosts": hosts, "attacker": by_mac.get(atk_mac), "pkts": pkts,
        "ind": {"label": ind_label, "vals": [round(v, 1) for v in ind]}, "gauge": gauge,
        "win": [round(lab["start_ts"] - t0, 2), round(lab["end_ts"] - t0, 2)] if lab else None,
        "alerts": al, "actions": acts, "arrow": arrow, "n_alerts_full": full_alerts,
    }


PAGE = r"""<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>__TITLE__</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--mut:#6b7280;--line:#d7dbe2;--red:#d62828;--grn:#1f9d55;--blu:#2e75b6;--org:#e67e22;--pur:#7b5ea7}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 "Pretendard","Apple SD Gothic Neo","Malgun Gothic",system-ui,sans-serif}
header{padding:16px 20px 6px}h1{margin:0;font-size:20px}header p{margin:4px 0 0;color:var(--mut)}
.ctrl{position:sticky;top:0;z-index:5;background:var(--bg);display:flex;gap:10px;align-items:center;padding:8px 20px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.ctrl button{border:1px solid var(--line);background:#fff;border-radius:8px;padding:6px 12px;font:inherit;cursor:pointer}
.ctrl button.on{background:var(--ink);color:#fff;border-color:var(--ink)}
.ctrl input[type=range]{flex:1;min-width:160px}.clock{font-variant-numeric:tabular-nums;min-width:110px;text-align:right;font-weight:600}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;padding:14px 20px 24px}@media(max-width:900px){.grid{grid-template-columns:1fr}}
.grid.one{grid-template-columns:1fr;max-width:1180px;margin:0 auto}.grid.one .panel{display:none}.grid.one .panel.focus{display:block;padding:18px 26px}
.grid.one .focus .ph h2{font-size:26px}.grid.one .focus .story{font-size:16px;min-height:0;margin:4px 0 8px}.grid.one .focus svg.net{max-height:46vh}
.grid.one .focus .chip{font-size:15px;padding:9px 12px}.grid.one .focus .chip b{font-size:16px}.grid.one .focus .det{font-size:14px;padding:3px 12px}
.grid.one .focus .why{font-size:15px}.grid.one .focus svg.spark{height:90px}.grid.one .focus .sl{font-size:13px}
.views{display:flex;gap:6px;align-items:center}.hint{color:var(--mut);font-size:12px}
.panel{background:var(--card);border:2px solid var(--line);border-radius:14px;padding:12px 14px;transition:border-color .25s,box-shadow .25s}
.panel.alarm{border-color:var(--red);box-shadow:0 0 0 3px rgba(214,40,40,.12)}
.panel.safe{border-color:var(--grn)}
.ph{display:flex;justify-content:space-between;align-items:baseline;gap:8px}.ph h2{margin:0;font-size:16px}.no{color:var(--mut);font-size:12px}
.story{color:var(--mut);font-size:12.5px;margin:2px 0 6px;min-height:36px}
svg.net{width:100%;height:auto;display:block}
.node circle{stroke-width:2}.node text{font-size:11px;font-weight:600;text-anchor:middle}
.edge{stroke:#b8c0cc;stroke-linecap:round}
.status{display:grid;grid-template-columns:1fr 1fr;gap:6px;margin:6px 0}
.chip{border-radius:9px;padding:6px 8px;background:#f1f3f6;font-size:12.5px}
.chip b{display:block;font-size:13.5px}.chip.red{background:#fde8e8;color:#8b1414}.chip.grn{background:#e6f6ec;color:#0f5f32}.chip.gry{color:var(--mut)}
.dets{display:flex;gap:6px;flex-wrap:wrap;margin:2px 0 6px}.det{font-size:12px;border-radius:999px;padding:2px 9px;border:1px solid var(--line);color:var(--mut)}
.det.miss{color:var(--red);border-color:var(--red);border-style:dashed}.det.hit{color:#fff;border-color:transparent}.det.rule.hit{background:var(--blu)}.det.ai.hit{background:var(--org)}.det.hybrid.hit{background:var(--pur)}
.why{font-size:12.5px;min-height:18px}
svg.spark{width:100%;height:64px;display:block;margin-top:4px}.sl{font-size:11.5px;color:var(--mut);display:flex;justify-content:space-between}
.gauge{height:8px;background:#eef0f3;border-radius:6px;overflow:hidden;margin:4px 0 2px}.gauge i{display:block;height:100%;background:var(--red);width:0}
footer{padding:0 20px 24px;color:var(--mut);font-size:12px}
@keyframes dash{to{stroke-dashoffset:-20}}.atk{stroke:var(--red);stroke-width:2.5;stroke-dasharray:6 4;animation:dash .6s linear infinite;fill:none}
</style></head><body>
<header><h1>__TITLE__</h1><p>같은 가상 LAN(스위치 s1 + 호스트 6대)에 서로 다른 공격을 걸었을 때 무엇이 보이고, 탐지기와 SDN이 어떻게 반응하는지 같은 시간축으로 비교합니다. 모든 값은 실험 기록을 그대로 재생한 것입니다.</p></header>
<div class="ctrl"><span class="views" id="views"><span>보기</span><button data-v="0" class="on">전체 2×2</button></span><button id="play" class="on">❚❚ 일시정지</button><button id="rew">⟲ 처음</button>
<span>속도</span><button data-s="1">1×</button><button data-s="3" class="on">3×</button><button data-s="8">8×</button>
<input id="seek" type="range" min="0" step="0.1" value="0"><span class="clock" id="clock">0.0 s</span><span class="hint">키: 0 전체 · 1~4 한 칸 · Space 재생 · R 처음</span></div>
<div class="grid" id="grid"></div>
<footer>범례 — 연결선 굵기: 그 초의 패킷량 · 빨간 점선 화살표: 공격 동작 · 그래프 음영: 정답 공격 구간 · 점선: 경보 · 탐지기 색: <span style="color:var(--blu)">규칙</span> / <span style="color:var(--org)">AI</span> / <span style="color:var(--pur)">혼합</span> · 실험 폴더: __RUNS__</footer>
<script>
const D=__DATA__;const TT=Math.max(...D.map(p=>p.dur));let T=TT,view=0;let t=0,speed=3,playing=true,last=null;
const DET={rule:"규칙",ai:"AI",hybrid:"혼합"};const ROLE={client:["#eaf1fb","#2e75b6"],attacker:["#fde8e8","#d62828"],gateway:["#e6f6ec","#1f9d55"],dhcp_server:["#f1ebfa","#7b5ea7"]};
const SW=[180,104];const $=(s,e=document)=>e.querySelector(s);const NS="http://www.w3.org/2000/svg";
function el(tag,attrs,parent){const e=document.createElementNS(NS,tag);for(const k in attrs)e.setAttribute(k,attrs[k]);parent&&parent.appendChild(e);return e}
const grid=$("#grid");
D.forEach((p,k)=>{const d=document.createElement("section");d.className="panel";d.innerHTML=
`<div class="ph"><h2>${k+1}. ${p.title}</h2><span class="no">${p.run}</span></div><div class="story">${p.story}</div>
<svg class="net" viewBox="0 0 360 210"></svg>
<div class="status"><div class="chip s-det gry"><b>탐지</b><span>대기 중</span></div><div class="chip s-blk gry"><b>차단</b><span>대기 중</span></div></div>
<div class="dets">${["rule","ai","hybrid"].map(x=>`<span class="det ${x}">${DET[x]}</span>`).join("")}</div>
<div class="why"></div>${p.gauge?`<div class="sl"><span>${p.gauge.label}</span><span class="gv"></span></div><div class="gauge"><i></i></div>`:""}
<div class="sl"><span>${p.ind.label}</span><span class="iv"></span></div><svg class="spark" viewBox="0 0 400 64" preserveAspectRatio="none"></svg>`;
grid.appendChild(d);p.el=d;const svg=$("svg.net",d);p.edges={};p.pos={};
p.hosts.forEach(h=>{p.pos[h.name]=[h.x,h.y];p.edges[h.name]=el("line",{x1:h.x,y1:h.y,x2:SW[0],y2:SW[1],class:"edge","stroke-width":1.5},svg)});
p.arrows=[];if(p.arrow&&p.arrow.from){(p.arrow.to||[]).forEach((to,ti)=>{const a=p.pos[p.arrow.from],b=to==="__switch__"?SW:p.pos[to];if(!a||!b)return;
const mx=(a[0]+b[0])/2+(b[1]-a[1])*0.25,my=(a[1]+b[1])/2-(b[0]-a[0])*0.25;const path=el("path",{d:`M${a[0]},${a[1]} Q${mx},${my} ${b[0]},${b[1]}`,class:"atk",opacity:0},svg);
const cx=(a[0]+b[0])/2,cy=(a[1]+b[1])/2,q=0.3,ax=(1-q)*(1-q)*a[0]+2*(1-q)*q*mx+q*q*b[0],ay=(1-q)*(1-q)*a[1]+2*(1-q)*q*my+q*q*b[1],dl=Math.hypot(mx-cx,my-cy)||1,ux=(mx-cx)/dl,uy=(my-cy)/dl;
const lb=el("text",{x:ax+ux*10,y:ay+uy*10+4,"font-size":10.5,"text-anchor":ux<-0.3?"end":ux>0.3?"start":"middle",fill:"#d62828","font-weight":700,stroke:"#fff","stroke-width":3.5,"paint-order":"stroke",opacity:0},svg);lb.textContent=ti===0?p.arrow.label:"";p.arrows.push(path,lb)})}
const s=el("g",{},svg);el("rect",{x:SW[0]-26,y:SW[1]-14,width:52,height:28,rx:6,fill:"#1d2330"},s);const st=el("text",{x:SW[0],y:SW[1]+4,"font-size":11,"text-anchor":"middle",fill:"#fff","font-weight":700},s);st.textContent="스위치 s1";
p.nodes={};p.hosts.forEach(h=>{const g=el("g",{class:"node"},svg);const c=ROLE[h.role]||ROLE.client;const cir=el("circle",{cx:h.x,cy:h.y,r:16,fill:c[0],stroke:c[1]},g);
const tx=el("text",{x:h.x,y:h.y+4,fill:c[1]},g);tx.textContent=h.name;const lock=el("text",{x:h.x+14,y:h.y-10,"font-size":15,opacity:0},g);lock.textContent="⛔";p.nodes[h.name]={cir,lock}});
const sp=$("svg.spark",d);const v=p.ind.vals,mx=Math.max(1,...v),X=i=>i/Math.max(1,TT)*400,Y=y=>60-y/mx*52;
if(p.win)el("rect",{x:X(p.win[0]),y:0,width:Math.max(2,X(p.win[1])-X(p.win[0])),height:64,fill:"#d62828",opacity:.09},sp);
el("polyline",{points:v.map((y,i)=>`${X(i)},${Y(y)}`).join(" "),fill:"none",stroke:"#1d2330","stroke-width":1.4},sp);
p.alerts.filter((a,i,arr)=>arr.findIndex(b=>b.det===a.det)===i).forEach(a=>el("line",{x1:X(a.t),x2:X(a.t),y1:0,y2:64,stroke:a.det==="ai"?"#e67e22":a.det==="hybrid"?"#7b5ea7":"#2e75b6","stroke-dasharray":"3 3","stroke-width":1.3},sp));
p.head=el("line",{x1:0,x2:0,y1:0,y2:64,stroke:"#d62828","stroke-width":2},sp);if(p.dur<TT)el("rect",{x:X(p.dur),y:0,width:400-X(p.dur),height:64,fill:"#f1f3f6"},sp)});
function fmt(x){return x.toFixed(1)+"초"}
function draw(){$("#clock").textContent=t.toFixed(1)+" s / "+T.toFixed(0)+" s";$("#seek").value=t;
D.forEach(p=>{const i=Math.min(p.ind.vals.length-1,Math.floor(t));const live=t<=p.dur;
for(const h in p.edges){const n=(p.pkts[h]||[])[i]||0;p.edges[h].setAttribute("stroke-width",(1.2+Math.min(9,Math.sqrt(n)*0.9)).toFixed(1));p.edges[h].setAttribute("stroke",h===p.attacker&&p.win&&t>=p.win[0]&&t<=p.win[1]?"#e88":"#b8c0cc")}
const inAtk=p.win&&t>=p.win[0]&&t<=p.win[1]&&live;p.arrows.forEach(a=>a.setAttribute("opacity",inAtk&&p.ind.vals[i]>0?1:inAtk?0.35:0));
$(".iv",p.el).textContent=live?(p.ind.vals[i]+""):"–";p.head.setAttribute("x1",t/Math.max(1,TT)*400);p.head.setAttribute("x2",t/Math.max(1,TT)*400);
if(p.gauge){const g=p.gauge.vals[i]||0;$(".gauge i",p.el).style.width=Math.min(100,g/p.gauge.max*100)+"%";$(".gv",p.el).textContent=Math.round(g)+(g>p.gauge.max?" (가득 참)":" / "+p.gauge.max)}
const seen=p.alerts.filter(a=>a.t<=t);const first=seen[0];const sd=$(".s-det",p.el),sb=$(".s-blk",p.el);
p.el.querySelectorAll(".det").forEach(x=>{const k=[...x.classList].find(c=>DET[c]);const a=p.alerts.find(z=>z.det===k);const hit=!!(a&&a.t<=t),miss=!a&&p.win&&t>p.win[1]+2;x.classList.toggle("hit",hit);x.classList.toggle("miss",!!miss);x.textContent=DET[k]+(hit&&p.win?" "+fmt(a.t-p.win[0]):miss?" 놓침":"")});
if(first){sd.className="chip s-det red";$("span",sd).textContent=(p.win?`공격 시작 후 ${fmt(first.t-p.win[0])} · `:"")+(first.who.includes("불가")?first.who:`${first.who} 지목`);$(".why",p.el).textContent="근거: "+first.summary}
else{sd.className="chip s-det "+(p.attack?"gry":(t>0?"grn":"gry"));$("span",sd).textContent=p.attack?(p.win&&t>p.win[1]+2?"탐지 실패 (경보 없음)":p.win&&t>=p.win[0]?"공격 진행 중…":"대기 중"):`경보 없음 (실험 ${Math.round(p.full_dur/60)}분 전체 ${p.n_alerts_full}건)`;$(".why",p.el).textContent=""}
const blk=p.actions.filter(a=>a.t<=t&&(a.action==="block"||a.action==="pre_drop"));
for(const h in p.nodes)p.nodes[h].lock.setAttribute("opacity",blk.some(b=>b.who===h)?1:0);
if(blk.length){const b=blk[0];sb.className="chip s-blk red";$("span",sb).textContent=`${b.who} ${b.action==="pre_drop"?"사전 차단":"차단"} · 시작 후 ${p.win?fmt(b.t-p.win[0]):fmt(b.t)}`}
else if(!p.actions.length&&p.attack&&first){sb.className="chip s-blk gry";$("span",sb).textContent=first.who.includes("불가")?"차단 불가 (가짜 MAC이라 막을 포트를 모름)":"차단 기록 없음 (오프라인 실험)"}
else if(p.attack&&!first&&p.win&&t>p.win[1]+2){sb.className="chip s-blk red";$("span",sb).textContent="경보가 없어 차단도 없음"}
else{sb.className="chip s-blk "+(p.attack?"gry":"grn");$("span",sb).textContent=p.attack?"대기 중":"차단 필요 없음"}
p.el.classList.toggle("alarm",!!first);p.el.classList.toggle("safe",!p.attack&&t>2)})}
// requestAnimationFrame은 미리보기 창·숨은 탭에서 멈추는 경우가 있어 타이머로 진행(초당 20회)
function tick(){const ts=Date.now();if(last!==null&&playing){t+=Math.min(1,(ts-last)/1000)*speed;if(t>T){t=T;setPlay(false)}}last=ts;draw()}
$("#seek").max=T;$("#seek").oninput=e=>{t=+e.target.value;draw()};
$("#play").onclick=()=>{if(t>=T)t=0;setPlay(!playing)};
$("#rew").onclick=()=>{t=0;draw()};document.querySelectorAll("[data-s]").forEach(b=>b.onclick=()=>{speed=+b.dataset.s;document.querySelectorAll("[data-s]").forEach(x=>x.classList.toggle("on",x===b))});
const views=$("#views");D.forEach((p,k)=>{const b=document.createElement("button");b.dataset.v=k+1;b.textContent=`${k+1}. ${p.title}`;views.appendChild(b)});
function setPlay(on){playing=on;$("#play").textContent=on?"❚❚ 일시정지":"▶ 재생";$("#play").classList.toggle("on",on)}
function setView(k){k=Math.max(0,Math.min(D.length,k|0));view=k;grid.classList.toggle("one",k>0);D.forEach((p,i)=>p.el.classList.toggle("focus",i===k-1));
views.querySelectorAll("button").forEach(b=>b.classList.toggle("on",+b.dataset.v===k));T=k?D[k-1].dur:TT;$("#seek").max=T;t=0;setPlay(true);
history.replaceState(null,"",k?"#"+k:location.pathname+location.search);draw()}
views.onclick=e=>{if(e.target.dataset.v!==undefined)setView(+e.target.dataset.v)};
D.forEach((p,k)=>p.el.querySelector(".ph h2").onclick=()=>setView(view===k+1?0:k+1));
document.addEventListener("keydown",e=>{if(e.key>="0"&&e.key<="9")setView(+e.key);else if(e.key===" "){e.preventDefault();$("#play").click()}else if(e.key==="r"||e.key==="R"){t=0;draw()}});
setView(+(location.hash.slice(1)||0));
setInterval(tick,50);
</script></body></html>"""


def render(panels: list, title: str) -> str:
    runs = ", ".join(html.escape(p["run"]) for p in panels)
    data = json.dumps(panels, ensure_ascii=False, separators=(",", ":"))
    return (PAGE.replace("__TITLE__", html.escape(title)).replace("__RUNS__", runs)
            .replace("__DATA__", data.replace("</", "<\\/")))


def main() -> None:
    p = argparse.ArgumentParser(description="공격 비교 관제 화면 HTML (P5)")
    p.add_argument("run_dirs", nargs="+", help="실험 폴더 (보통 4개: 정상·공격 3개)")
    p.add_argument("--out", default=str(ROOT / "eval" / "results" / "showcase.html"))
    p.add_argument("--title", default="공격 비교 관제 화면")
    p.add_argument("--clip", type=float, default=None,
                   help="재생 길이(초). 기본: 공격 실험 중 가장 긴 것(정상 실험은 앞부분만 재생)")
    a = p.parse_args()
    dirs = [Path(d) for d in a.run_dirs]
    panels = [build_panel(d) for d in dirs]
    clip = a.clip or max((pp["full_dur"] for pp in panels if pp["attack"]), default=None)
    if clip:
        panels = [build_panel(d, clip) for d in dirs]
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(panels, a.title), encoding="utf-8")
    print(f"[showcase] {len(panels)}칸 → {out} ({out.stat().st_size:,}B)")


if __name__ == "__main__":
    main()
