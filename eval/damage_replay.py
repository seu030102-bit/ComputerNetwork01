#!/usr/bin/env python3
"""차단 끔/켬 피해 비교를 브라우저에서 재생하는 HTML 한 장 (설치 불필요).

    python3 eval/damage_replay.py data/runs/<off> data/runs/<on> ... --out eval/results/damage_replay.html

같은 공격을 차단을 끈 실험과 켠 실험으로 짝지어 나란히 재생한다. 피해자(h1)의 웹 접속이
공격 중에 끊기는 모습(끔)과 계속되는 모습(켬)을 같은 시간축에서 비교한다. 모든 값은
실험 폴더의 impact.ndjson·labels·actions 기록을 그대로 재생한 것이다(eval/impact.py와 같은 출처).

run.py가 LAB_IMPACT=1로 돌 때만 impact.ndjson이 생긴다. 짝은 meta.json의 scenario와
notes의 enforce=0 여부로 정한다(eval/run_impact.sh가 번갈아 만든다).
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval.impact import GATEWAY, measure  # noqa: E402

# 공격마다 피해가 드러나는 지표 (재생 화면에서 강조)
KEY = {"arp_spoof": "h1", "dhcp_rogue": "fake", "dhcp_starve": "join", "http_flood": "web"}
KO = {"arp_spoof": "ARP 스푸핑", "dhcp_rogue": "가짜 DHCP 서버", "dhcp_starve": "DHCP 고갈",
      "http_flood": "HTTP 플러드", "syn_flood": "SYN 플러드", "mac_flood": "MAC 플러딩",
      "port_scan": "포트 스캔", "dns_spoof": "DNS 스푸핑"}


def jl(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


def side(run: Path) -> dict:
    """한 실험을 초 단위 재생 자료로. t=0은 공격 시작."""
    labels = jl(run / "labels.jsonl")
    probes = jl(run / "impact.ndjson")
    meta = json.loads((run / "meta.json").read_text(encoding="utf-8")) if (run / "meta.json").exists() else {}
    if not labels or not probes:
        return {}
    lab = labels[0]
    s, e = lab["start_ts"], lab["end_ts"]
    dur = int(e - s) + 1
    enforce = "enforce=0" not in (meta.get("notes") or "")
    web = [p for p in probes if p["probe"] == "web"]
    # 초마다 그때까지 쌓인 웹 성공/시도 (공격 시작 이후만)
    # 큰 숫자 = 피해자 h1의 누적 웹 성공률 (점은 h1·h2 모두)
    ok = [0] * (dur + 1)
    tot = [0] * (dur + 1)
    pts = []
    for p in web:
        rel = p["ts"] - s
        if rel < 0:
            continue
        i = min(dur, int(rel))
        if p["host"] == "h1":
            tot[i] += 1
            ok[i] += 1 if p["ok"] else 0
        pts.append({"t": round(rel, 2), "host": p["host"], "ok": bool(p["ok"]), "ms": p.get("ms")})
    cum_ok = cum_tot = 0
    rate = []
    for i in range(dur + 1):
        cum_ok += ok[i]
        cum_tot += tot[i]
        rate.append(round(100 * cum_ok / cum_tot, 1) if cum_tot else None)
    acts = [{"t": round(a["ts"] - s, 2), "action": a.get("action")}
            for a in jl(run / "actions.jsonl")
            if a.get("ok") and a.get("action") in ("block", "pre_drop") and a["ts"] >= s - 2]
    m = measure(run) or {}
    joins = [{"t": round(p["ts"] - s, 2), "ok": bool(p["ok"]),
              "fake": bool(p["ok"] and p.get("router") and p["router"] != GATEWAY)}
             for p in probes if p["probe"] == "join"]
    return {
        "run": run.name, "enforce": enforce, "dur": dur,
        "web_pts": pts, "rate": rate, "join_pts": joins,
        "block_t": round(min((a["t"] for a in acts), default=0), 2) if acts else None,
        "summary": {
            "web": f"{m.get('web_ok', 0)}/{m.get('web_n', 0)}",
            "h1": f"{m.get('h1_ok', 0)}/{m.get('h1_n', 0)}",
            "took": m.get("took"),
            "join_ok": f"{m.get('join_ok', 0)}/{m.get('join_n', 0)}",
            "join_fake": m.get("join_fake", 0),
            "join_n": len(joins),
            "web_all": f"{m.get('web_ok', 0)}/{m.get('web_n', 0)}",
        },
    }


def pairs(dirs: list[Path]) -> list[dict]:
    """같은 공격의 끔/켬을 짝짓는다. 여러 회가 있으면 첫 짝을 쓴다."""
    by: dict[str, dict[bool, Path]] = defaultdict(dict)
    for d in dirs:
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8")) if (d / "meta.json").exists() else {}
        scn = meta.get("scenario")
        if not scn:
            continue
        enforce = "enforce=0" not in (meta.get("notes") or "")
        by[scn].setdefault(enforce, d)
    out = []
    for scn, m in by.items():
        if False in m and True in m:
            off, on = side(m[False]), side(m[True])
            if off and on:
                out.append({"scenario": scn, "title": KO.get(scn, scn), "key": KEY.get(scn, "h1"), "off": off, "on": on,
                            "dur": max(off["dur"], on["dur"])})
    return out


PAGE = r"""<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>__TITLE__</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--mut:#6b7280;--line:#d7dbe2;--red:#d62828;--grn:#1f9d55}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 "Pretendard","Malgun Gothic",system-ui,sans-serif}
header{padding:16px 20px 6px}h1{margin:0;font-size:20px}header p{margin:4px 0 0;color:var(--mut);max-width:70em}
.ctrl{position:sticky;top:0;z-index:5;background:var(--bg);display:flex;gap:10px;align-items:center;padding:8px 20px;border-bottom:1px solid var(--line);flex-wrap:wrap}
.ctrl button{border:1px solid var(--line);background:#fff;border-radius:8px;padding:6px 12px;font:inherit;cursor:pointer}
.ctrl button.on{background:var(--ink);color:#fff;border-color:var(--ink)}
.ctrl select{font:inherit;padding:5px 8px;border-radius:8px;border:1px solid var(--line)}
.ctrl input[type=range]{flex:1;min-width:160px}.clock{font-variant-numeric:tabular-nums;min-width:120px;text-align:right;font-weight:600}
.pair{display:grid;grid-template-columns:1fr 1fr;gap:14px;padding:14px 20px 24px;max-width:1200px}
@media(max-width:800px){.pair{grid-template-columns:1fr}}
.col{background:var(--card);border:2px solid var(--line);border-radius:14px;padding:14px 16px}
.col.off{border-color:var(--red)}.col.on{border-color:var(--grn)}
.col h2{margin:0 0 2px;font-size:16px}.col .tag{font-size:12.5px;font-weight:700}.off .tag{color:var(--red)}.on .tag{color:var(--grn)}
.col .run{color:var(--mut);font-size:11.5px;margin-bottom:8px}
.big{font-size:34px;font-weight:800;font-variant-numeric:tabular-nums}.big small{font-size:14px;font-weight:600;color:var(--mut)}
.bar{height:12px;background:#eef0f3;border-radius:7px;overflow:hidden;margin:6px 0}.bar i{display:block;height:100%;width:0;transition:width .15s}
.off .bar i{background:var(--red)}.on .bar i{background:var(--grn)}
svg.spark{width:100%;height:90px;display:block;margin:6px 0 2px}
.dots{display:flex;flex-wrap:wrap;gap:3px;margin:6px 0;min-height:14px}.dot{width:10px;height:10px;border-radius:2px;background:#e3e7ec}.dot.ok{background:var(--grn)}.dot.bad{background:var(--red)}
.rows{margin-top:8px;font-size:12.5px}.rows div{display:flex;justify-content:space-between;padding:2px 0;border-top:1px dashed var(--line)}
.rows div.key{background:#fff7d6;border-top:1px solid #e9c46a;font-weight:700;padding:3px 4px}
.blk{color:var(--grn);font-weight:600;font-size:12.5px;min-height:18px;margin-top:4px}
footer{padding:0 20px 24px;color:var(--mut);font-size:12px;max-width:70em}
.leg{color:var(--mut);font-size:12px}
</style></head><body>
<header><h1>__TITLE__</h1>
<p>같은 공격을 <b style="color:var(--red)">차단을 끄고</b> 한 번, <b style="color:var(--grn)">차단을 켜고</b> 한 번 걸었을 때 피해자(h1)의 웹 접속이 어떻게 달라지는지 같은 시간축으로 재생합니다. 모든 값은 실험 기록을 그대로 재생한 것입니다.</p></header>
<div class="ctrl"><span>공격</span><select id="pick"></select>
<button id="play" class="on">❚❚ 일시정지</button><button id="rew">⟲ 처음</button>
<span>속도</span><button data-s="1">1×</button><button data-s="2" class="on">2×</button><button data-s="4">4×</button>
<input id="seek" type="range" min="0" step="0.1" value="0"><span class="clock" id="clock">0.0 s</span></div>
<div class="pair" id="pair"></div>
<footer id="foot"></footer>
<script>
const D=__DATA__;let pi=0,t=0,speed=2,playing=true,last=null;
const $=(s,e=document)=>e.querySelector(s);const NS="http://www.w3.org/2000/svg";
const pick=$("#pick");D.forEach((p,i)=>{const o=document.createElement("option");o.value=i;o.textContent=`${i+1}. ${p.title}`;pick.appendChild(o)});
function spark(side,dur){const w=400,h=90,X=i=>i/Math.max(1,dur)*w,Y=r=>h-4-(r==null?0:r)/100*(h-12);
let pts="";side.rate.forEach((r,i)=>{if(r!=null)pts+=(pts?" ":"")+X(i)+","+Y(r)});
return {w,h,X,Y,pts}}
function build(){const p=D[pi];const pair=$("#pair");pair.innerHTML="";p._sides={};
[["off",p.off],["on",p.on]].forEach(([cls,s])=>{const c=document.createElement("section");c.className="col "+cls;
const sp=spark(s,p.dur);
c.innerHTML=`<div class="tag">${cls==="off"?"⛔ 차단 끔":"🛡️ 차단 켬"}</div><h2>${p.title}</h2><div class="run">${s.run}</div>
<div class="big"><span class="rate">–</span><small> % 피해자 h1 웹 접속 성공 (누적)</small></div>
<div class="bar"><i class="rfill"></i></div>
<svg class="spark" viewBox="0 0 ${sp.w} ${sp.h}" preserveAspectRatio="none">
<line x1="0" y1="${sp.Y(100)}" x2="${sp.w}" y2="${sp.Y(100)}" stroke="#d7dbe2" stroke-dasharray="3 3"/>
<polyline class="line" fill="none" stroke="${cls==="off"?"#d62828":"#1f9d55"}" stroke-width="2" points=""/>
<line class="head" x1="0" x2="0" y1="0" y2="${sp.h}" stroke="#1d2330" stroke-width="1.5"/></svg>
<div class="leg">웹 접속 시도 (h1·h2, 초록=성공 빨강=실패)</div><div class="dots"></div>
<div class="blk"></div>
<div class="rows"><div class="${p.key==="h1"?"key":""}"><span>피해자 h1 웹 접속</span><b class="sh1">–</b></div>
<div class="${p.key==="web"?"key":""}"><span>h1·h2 전체 웹 접속</span><b class="sall">–</b></div>
<div><span>공격자에게 간 h1 패킷 (실험 전체)</span><b>${s.summary.took==null?"측정 안 함":s.summary.took}</b></div>
${s.summary.join_n?`<div class="${p.key==="join"?"key":""}"><span>새 기기 주소 받음</span><b class="sjo">–</b></div><div class="${p.key==="fake"?"key":""}"><span>가짜 게이트웨이 받은 새 기기</span><b class="sjf">–</b></div>`:""}</div>`;
pair.appendChild(c);p._sides[cls]={el:c,s,sp,line:$(".line",c),head:$(".head",c)}});
$("#seek").max=p.dur;$("#foot").textContent=`실험 폴더 — 끔: ${p.off.run} · 켬: ${p.on.run}. 값은 eval/impact.py와 같은 기록에서 재생.`;
t=0;setPlay(true);draw()}
function draw(){const p=D[pi];$("#clock").textContent=t.toFixed(1)+" s / "+p.dur+" s";$("#seek").value=t;
for(const cls in p._sides){const o=p._sides[cls],s=o.s;const i=Math.min(s.rate.length-1,Math.floor(t));
const r=s.rate[i];$(".rate",o.el).textContent=r==null?"–":r;$(".rfill",o.el).style.width=(r||0)+"%";
o.line.setAttribute("points",s.rate.slice(0,i+1).map((y,j)=>y==null?null:o.sp.X(j)+","+o.sp.Y(y)).filter(Boolean).join(" "));
o.head.setAttribute("x1",o.sp.X(t));o.head.setAttribute("x2",o.sp.X(t));
const dots=$(".dots",o.el);const shown=s.web_pts.filter(w=>w.t<=t);
if(dots.childElementCount!==shown.length){dots.innerHTML="";shown.forEach(w=>{const d=document.createElement("span");d.className="dot "+(w.ok?"ok":"bad");d.title=`${w.host} ${w.t}s ${w.ok?"성공":"실패"}${w.ms?" "+w.ms+"ms":""}`;dots.appendChild(d)})}
const h1=shown.filter(w=>w.host==="h1");$(".sh1",o.el).textContent=`${h1.filter(w=>w.ok).length}/${h1.length}`;
$(".sall",o.el).textContent=`${shown.filter(w=>w.ok).length}/${shown.length}`;
const js=s.join_pts.filter(j=>j.t<=t);if($(".sjo",o.el)){$(".sjo",o.el).textContent=`${js.filter(j=>j.ok).length}/${js.length}`;const nf=js.filter(j=>j.fake).length;const e=$(".sjf",o.el);e.textContent=`${nf}/${js.length}`;e.style.color=nf?"#d62828":"inherit"}
const blk=$(".blk",o.el);blk.textContent=(s.block_t!=null&&t>=s.block_t)?`🛡️ ${s.block_t.toFixed(1)}초에 공격자 차단`:(cls==="on"&&s.block_t!=null?`차단 예정: ${s.block_t.toFixed(1)}초`:"")}}
function tick(){const ts=Date.now();if(last!=null&&playing){t+=Math.min(1,(ts-last)/1000)*speed;if(t>=D[pi].dur){t=D[pi].dur;setPlay(false)}}last=ts;draw()}
function setPlay(on){playing=on;$("#play").textContent=on?"❚❚ 일시정지":"▶ 재생";$("#play").classList.toggle("on",on)}
$("#play").onclick=()=>{if(t>=D[pi].dur)t=0;setPlay(!playing)};$("#rew").onclick=()=>{t=0;draw()};
$("#seek").oninput=e=>{t=+e.target.value;draw()};
pick.onchange=()=>{pi=+pick.value;build()};
document.querySelectorAll("[data-s]").forEach(b=>b.onclick=()=>{speed=+b.dataset.s;document.querySelectorAll("[data-s]").forEach(x=>x.classList.toggle("on",x===b))});
document.addEventListener("keydown",e=>{if(e.key===" "){e.preventDefault();$("#play").click()}else if(e.key==="r"||e.key==="R"){t=0;draw()}});
build();setInterval(tick,50);
</script></body></html>"""


def render(data: list, title: str) -> str:
    j = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return PAGE.replace("__TITLE__", html.escape(title)).replace("__DATA__", j)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description="차단 끔/켬 피해 재생 HTML")
    p.add_argument("run_dirs", nargs="+", type=Path)
    p.add_argument("--out", type=Path, default=ROOT / "eval" / "results" / "damage_replay.html")
    p.add_argument("--title", default="차단이 피해를 얼마나 줄이나 — 끔/켬 비교 재생")
    a = p.parse_args()
    data = pairs(a.run_dirs)
    if not data:
        sys.exit("끔/켬 짝을 찾지 못했습니다 (LAB_IMPACT=1로 만든 실험이 쌍으로 필요)")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(render(data, a.title), encoding="utf-8")
    print(f"[damage_replay] {len(data)}쌍 → {a.out} ({a.out.stat().st_size:,}B)")


if __name__ == "__main__":
    main()
