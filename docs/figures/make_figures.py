#!/usr/bin/env python3
"""보고서 그림 만들기: python3 docs/figures/make_figures.py  (나눔고딕 필요: apt install fonts-nanum)

그래프 값은 eval/results/w15/dhcp_port_decision.csv 에서 읽는다.
"""
from __future__ import annotations

import csv
import statistics as st
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

HERE = Path(__file__).resolve().parent
DATA = HERE.parents[1] / "eval" / "results" / "w15" / "dhcp_port_decision.csv"
INK, MUTED, GRID, BLUE, ORANGE = "#191919", "#666666", "#e4e4e4", "#257de0", "#f47230"
plt.rcParams.update({"font.family": "NanumGothic", "axes.unicode_minus": False, "text.color": INK,
                     "axes.labelcolor": MUTED, "xtick.color": MUTED, "ytick.color": MUTED, "font.size": 11})


def system() -> None:
    fig, ax = plt.subplots(figsize=(11, 4.9), dpi=200)
    ax.set_xlim(0, 111)
    ax.set_ylim(0, 49)
    ax.axis("off")

    def box(x, y, w, h, title, body="", face="#f6f7f9", edge="#c9ced6"):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.2",
                                    fc=face, ec=edge, lw=1.1))
        ax.text(x + w / 2, y + h - 2.6 if body else y + h / 2, title, ha="center", va="center",
                fontsize=11.5, fontweight="bold")
        if body:
            ax.text(x + w / 2, (y + y + h - 4.4) / 2, body, ha="center", va="center", fontsize=9.6,
                    color=MUTED, linespacing=1.55)

    def arrow(p, q, text="", dy=1.6, color="#7a828e", style="arc3,rad=0", ls="-"):
        ax.add_patch(FancyArrowPatch(p, q, arrowstyle="-|>", mutation_scale=13, lw=1.4, color=color,
                                     connectionstyle=style, linestyle=ls, shrinkA=0, shrinkB=0))
        if text:
            ax.text((p[0] + q[0]) / 2, (p[1] + q[1]) / 2 + dy, text, ha="center", fontsize=9.2, color=MUTED)

    box(1, 17, 20, 21, "가상 LAN (Mininet)", "정상 PC h1–h3\n공격자 h4, h5\n게이트웨이, DHCP 서버\n스위치 1대 또는 3대")
    box(28, 20, 17, 15, "캡처·특징", "미러 포트를 실시간\n캡처, 1초·5초 창")
    box(52, 34, 20, 11, "규칙 탐지", "9개 규칙, 누적 창")
    box(52, 21.5, 20, 11, "AI 탐지", "Random Forest\n공격별 임계치 0.95")
    box(52, 5, 20, 12.5, "LLM 판정 (보조)", "느리고 호출 한도가 있어\n기본 경로에서 제외", face="#ffffff", edge="#d9dde3")
    box(85, 20, 25, 19, "SDN 컨트롤러 (OS-Ken)", "위조 ARP 사전 차단\n공격 포트 찾기\nMAC·포트 차단, 해제",
        face="#eaf2fc", edge=BLUE)
    arrow((21, 27.5), (28, 27.5))
    arrow((45, 29), (52, 38.5))
    arrow((45, 27.5), (52, 27.2))
    arrow((45, 25), (52, 12.5), ls=(0, (4, 3)))
    arrow((72, 39.5), (85, 34))
    arrow((72, 27), (85, 28.5))
    arrow((72, 11.5), (85, 23), ls=(0, (4, 3)))
    ax.text(78.4, 31.6, "둘 중 하나라도\n경보하면", ha="center", va="center", fontsize=8.8, color=MUTED)
    # 차단 흐름이 스위치로 돌아감
    ax.plot([97.5, 97.5, 11], [20, 2, 2], color=BLUE, lw=1.6)
    arrow((11, 2), (11, 17), color=BLUE)
    ax.text(33, 3.2, "OpenFlow 차단 규칙", fontsize=9.6, color=INK, ha="center")
    fig.savefig(HERE / "system.png", bbox_inches="tight", facecolor="white")
    plt.close(fig)


def dhcp() -> None:
    rows = list(csv.DictReader(open(DATA, encoding="utf-8")))
    vers = ["v1", "v2", "v3"]
    names = {"v1": "① 새 MAC 10개를 기다림\n(12/23, 팀 PC)", "v2": "② DHCP 새 MAC 2개면 차단\n(12/24, 팀 PC)",
             "v3": "③ 버려진 MAC 3개면 차단\n(12/26, 팀 PC)"}
    col = {"v1": "#9aa1ab", "v2": ORANGE, "v3": BLUE}
    fig, (a, b) = plt.subplots(1, 2, figsize=(11, 4.3), dpi=200, gridspec_kw={"width_ratios": [1.45, 1], "wspace": 0.5})
    for i, v in enumerate(vers):
        t = sorted(float(r["block_s"]) for r in rows if r["kind"] == "attack" and r["version"] == v
                   and r["env"] == "team-wsl2")
        y = len(vers) - 1 - i
        off = [(k - (len(t) - 1) / 2) * 0.115 for k in range(len(t))]
        a.scatter(t, [y + o for o in off], s=62, color=col[v], edgecolor="white", linewidth=1.4, zorder=3)
        m = st.median(t)
        a.plot([m, m], [y - .29, y + .29], color=INK, lw=2, zorder=2)
        a.text(m if m > 4 else .35, y + .36, f"중앙값 {m:.1f}초", ha="center" if m > 4 else "left", fontsize=10.5, fontweight="bold")
    a.set_yticks([2, 1, 0], [names[v] for v in vers], fontsize=10, color=INK)
    a.set_ylim(-.5, 2.7)
    a.set_xlim(0, 36)
    a.set_xlabel("공격 시작부터 차단까지 (초). 점 하나가 실험 1회")
    a.set_title("느린 DHCP 고갈 공격을 막는 데 걸린 시간", loc="left", fontsize=12, fontweight="bold", pad=12)
    a.grid(axis="x", color=GRID, lw=.8)
    a.set_axisbelow(True)

    ns, w = [3, 6, 10], 0.3
    for j, v in enumerate(["v2", "v3"]):
        for i, n in enumerate(ns):
            g = [r for r in rows if r["kind"] == "join" and r["version"] == v and r["env"] == "sandbox"   # 수정 전후 같은 환경
                 and int(r["devices"]) == n]
            tot, ok = sum(int(r["devices"]) for r in g), sum(int(r["acked"]) for r in g)
            pct = 100 * ok / tot
            x = i + (j - .5) * (w + .08)
            b.bar(x, max(pct, 0.8), w, color=col[v], zorder=3)
            b.text(x, pct + 3, f"{ok}/{tot}", ha="center", fontsize=9.5)
    b.set_xticks(range(3), [f"{n}대" for n in ns], color=INK)
    b.set_xlabel("한 포트에 동시에 접속한 정상 기기")
    b.set_ylim(0, 118)
    b.set_yticks([0, 50, 100], ["0%", "50%", "100%"])
    b.set_title("주소를 받은 정상 기기 (받은 대수/전체)", loc="left", fontsize=12, fontweight="bold", pad=12)
    b.grid(axis="y", color=GRID, lw=.8)
    b.set_axisbelow(True)
    for c, t in ((ORANGE, "② 수정 전"), (BLUE, "③ 수정 후")):
        b.bar(0, 0, color=c, label=t)
    b.legend(frameon=False, ncol=2, loc="upper center", bbox_to_anchor=(0.5, -0.15), fontsize=10)
    for x in (a, b):
        for s in ("top", "right", "left"):
            x.spines[s].set_visible(False)
        x.spines["bottom"].set_color("#c9ced6")
        x.tick_params(length=0)
    fig.savefig(HERE / "dhcp_before_after.png", bbox_inches="tight", facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    system()
    if DATA.exists():
        dhcp()
