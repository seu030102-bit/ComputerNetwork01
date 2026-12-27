"""Streamlit 대시보드 (P5, 12주차).

경보 자동 갱신: 경보·행동 파일을 주기적으로 감시해 새 경보를 실시간 표시합니다.

실행 (대시보드 전용 venv에서):
    ~/.venvs/dash/bin/streamlit run dashboard/app.py
"""

from __future__ import annotations

import time
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dashboard.load import (  # noqa: E402
    action_rows, alert_rows, blocked_now, clip_rows, file_sizes, is_running, list_runs, notice_rows,
    load_actions, request_unblock, summarize, traffic_rows,
    load_llm_analysis, save_llm_analysis,
)

_REFRESH_DEFAULT = 5


def _run_label(run_dir: Path, live: bool) -> str:
    return f"🔴 {run_dir.name}" if live else run_dir.name


def _blocked_panel(run_dir: Path, running: bool) -> None:
    """지금 막혀 있는 대상과 해제 버튼. 해제는 도는 중인 실험에서만 할 수 있다."""
    st.subheader("지금 차단 중")
    if not running:
        st.caption("실험이 끝나 차단 규칙도 사라졌습니다. 해제는 실험이 도는 동안에만 할 수 있습니다.")
        return
    held = blocked_now(load_actions(run_dir), time.time())
    if not held:
        st.info("막혀 있는 대상이 없습니다.")
        return
    st.caption("해제해도 공격이 계속되면 다시 막습니다.")
    for i, a in enumerate(held):
        tgt = a.get("target") or {}
        what = tgt.get("mac") or "포트 전체"
        left, right = st.columns([5, 1])
        left.write(f"**{what}** · {tgt.get('sw') or '-'} 포트 {tgt.get('port')} · {a.get('reason', '')}")
        if right.button("차단 해제", key=f"unblock-{tgt.get('sw')}-{tgt.get('mac')}-{tgt.get('port')}-{i}"):
            err = request_unblock(tgt.get("mac"), tgt.get("port"))
            if err:
                st.error(err)
            else:
                st.success("해제를 요청했습니다. 다음 갱신 때 차단 목록에 반영됩니다.")


def _clip_panel(run_dir: Path) -> None:
    st.subheader("경보 앞뒤 패킷")
    clips = clip_rows(run_dir)
    if not clips:
        st.info("저장된 패킷이 없습니다. `run_demo.sh ... --live --clip`으로 실행하면 경보마다 저장합니다.")
        return
    i = st.selectbox("내려받을 경보", range(len(clips)), key="clip_sel",
                     format_func=lambda n: f"{clips[n]['attack']} | {clips[n]['alert_id']} | "
                                           f"패킷 {clips[n]['packets']}개")
    st.download_button("pcap 내려받기", clips[i]["path"].read_bytes(),
                       file_name=f"{run_dir.name}-{clips[i]['path'].name}",
                       mime="application/vnd.tcpdump.pcap")


def _llm_panel(run_dir: Path, alert_row_list: list[dict]) -> None:
    """경보 한 건을 고르면 LLM 설명을 생성·표시하는 패널.

    - "설명 생성" 버튼을 눌렀을 때만 analyze()를 호출한다(자동 갱신 시 호출 금지).
    - 저장된 결과가 있으면 버튼 없이도 표시한다.
    - 키가 없으면 "키 없음 → 템플릿" 안내를 보여 준다.
    """
    st.subheader("LLM 경보 설명")
    if not alert_row_list:
        st.info("경보가 없어 LLM 설명을 생성할 수 없습니다.")
        return

    # 경보 선택 (alert_id 기준)
    alert_ids = [str(r.get("근거", ""))[:0] or f"idx-{i}"
                 for i, r in enumerate(alert_row_list)]
    # alert_rows()가 alert_id를 직접 노출하지 않으므로 load_alerts로 재로딩
    from dashboard.load import load_alerts as _load_alerts  # noqa: PLC0415
    alerts = _load_alerts(run_dir)
    if not alerts:
        return
    id_labels = [f"{a.get('attack','-')} | {a.get('detector','-')} | {a.get('alert_id','-')}"
                 for a in alerts]
    sel_idx = st.selectbox("경보 선택", range(len(id_labels)),
                           format_func=lambda i: id_labels[i],
                           key="llm_alert_sel")
    sel_alert = alerts[sel_idx]
    aid = sel_alert.get("alert_id", f"idx-{sel_idx}")

    saved = load_llm_analysis(run_dir)

    if aid in saved:
        _show_llm_result(saved[aid])
        return

    # 아직 분석 결과 없음 → 버튼
    from llm.analyst import make_client, analyze, find_block  # noqa: PLC0415
    from dashboard.load import _load as _dl  # noqa: PLC0415

    has_key = make_client() is not None
    if not has_key:
        st.info("API 키(ANTHROPIC_API_KEY/~/.anthropic_key, "
                "GEMINI_API_KEY/~/.gemini_key 또는 "
                "CURSOR_API_KEY/~/.cursor_key)가 없습니다. "
                "버튼을 누르면 규칙 기반 템플릿으로 설명을 생성합니다.")

    if st.button("설명 생성", key="llm_gen_btn"):
        client = make_client()  # 키 없으면 None
        actions = _dl(run_dir, "actions.jsonl")
        block = find_block(aid, actions)
        with st.spinner("분석 중…"):
            result = analyze(sel_alert, client, block=block)
        result["analysis_ts"] = time.time()
        save_llm_analysis(run_dir, result)
        _show_llm_result(result)


def _show_llm_result(r: dict) -> None:
    source_label = "LLM" if r.get("source") == "llm" else "템플릿"
    ts_str = ""
    if r.get("analysis_ts"):
        import datetime  # noqa: PLC0415
        ts_str = f" | 분석 시각 {datetime.datetime.fromtimestamp(r['analysis_ts']).strftime('%H:%M:%S')}"
    st.caption(f"작성: {source_label} | 신뢰도: {r.get('confidence','-')}{ts_str}")
    st.write(r.get("summary", ""))
    pts = r.get("evidence_points") or []
    if pts:
        st.write("**근거:**")
        for p in pts:
            st.write(f"- {p}")
    st.write(f"**권고:** {r.get('recommendation','')}")
    warnings = r.get("warnings") or []
    if warnings:
        for w in warnings:
            st.warning(w)


def main() -> None:
    st.set_page_config(page_title="LAN 공격 탐지 대시보드", page_icon="🛡️",
                       layout="wide")
    st.title("🛡️ LAN 공격 탐지 대시보드")

    # --- 사이드바 ---
    with st.sidebar:
        st.header("설정")
        auto_refresh = st.checkbox("실시간 자동 갱신", value=True)
        refresh_interval = (
            st.slider("갱신 주기 (초)", min_value=2, max_value=30,
                      value=_REFRESH_DEFAULT, step=1)
            if auto_refresh else _REFRESH_DEFAULT
        )
        st.divider()

        runs = list_runs()
        if not runs:
            st.warning("data/runs 에 실험 결과가 없습니다. 먼저 env/run.py 를 실행하세요.")
            return

        live_set = {r for r in runs if is_running(r)}
        labels = [_run_label(r, r in live_set) for r in runs]
        label_to_run = dict(zip(labels, runs))

        # 처음 접속 시: 라이브 실험 있으면 그것을, 없으면 최신 실험 선택
        if "run_label" not in st.session_state or st.session_state.run_label not in labels:
            live_labels = [lb for lb in labels if lb.startswith("🔴")]
            st.session_state.run_label = live_labels[0] if live_labels else labels[0]

        st.session_state.run_label = st.selectbox(
            "실험 선택", labels,
            index=labels.index(st.session_state.run_label),
        )

    run_dir = label_to_run[st.session_state.run_label]
    is_running_now = run_dir in live_set

    # 실험이 바뀌면 이전 파일 크기 초기화
    if st.session_state.get("prev_run") != run_dir.name:
        st.session_state.prev_run = run_dir.name
        st.session_state.prev_sizes = {}

    prev_sizes = st.session_state.get("prev_sizes", {})
    curr_sizes = file_sizes(run_dir)
    has_new = curr_sizes != prev_sizes
    st.session_state.prev_sizes = curr_sizes

    # --- 헤더 뱃지 ---
    col_title, col_badge = st.columns([7, 1])
    with col_title:
        st.subheader(f"실험: `{run_dir.name}`")
    with col_badge:
        if is_running_now:
            st.success("🔴 LIVE")
        elif has_new:
            st.info("🔄 갱신됨")

    # --- 요약 메트릭 ---
    s = summarize(run_dir)
    c1, c2, c3, c4 = st.columns([3, 3, 1, 1])
    c1.metric("시나리오", s["scenario"])
    c2.metric("공격", ", ".join(dict.fromkeys(s["attacks"])) or "-")
    c3.metric("경보 수", s["n_alerts"])
    c4.metric("차단 수", s["n_actions"])

    # --- 트래픽 ---
    st.subheader("트래픽 (최근 2분)")
    traffic = traffic_rows(run_dir)
    if traffic:
        st.line_chart(traffic, x="초", y="패킷/초", height=200)
    else:
        st.info("특징 기록이 없습니다.")

    # --- 차단 상태 (관리자가 바로 보고 풀 수 있게 위쪽에) ---
    _blocked_panel(run_dir, is_running_now)

    # --- 규칙·AI가 설명하지 못한 이상 ---
    notices = notice_rows(run_dir)
    if notices:
        st.warning(f"알 수 없는 이상 {len(notices)}건: 규칙과 AI가 아는 공격이 아닙니다. 자동으로 막지 않으니 직접 확인하세요.")
        st.dataframe(notices, use_container_width=True)

    # --- 경보 목록 ---
    st.subheader("경보 목록")
    if s["by_detector"]:
        st.caption("탐지기별 경보 수: " + ", ".join(f"{k} {n}" for k, n in s["by_detector"].items()))
    rows = alert_rows(run_dir)
    if rows:
        st.dataframe(rows, use_container_width=True)
    else:
        st.info("경보 없음 (정상이거나 탐지기를 아직 안 돌림).")

    # --- SDN 차단 목록 ---
    st.subheader("SDN 차단 목록")
    arows = action_rows(run_dir)
    if arows:
        st.dataframe(arows, use_container_width=True)
    else:
        st.info("차단 기록 없음.")

    _clip_panel(run_dir)

    # --- 사건 보고서 ---
    if rows or arows or notices:
        from eval.incident import render  # noqa: PLC0415
        st.download_button("사건 보고서 내려받기", render(run_dir),
                           file_name=f"incident-{run_dir.name}.md", mime="text/markdown")

    # --- 호스트 구성 ---
    with st.expander("호스트 구성"):
        st.dataframe(s["hosts"], use_container_width=True)

    # --- LLM 설명 패널 ---
    _llm_panel(run_dir, rows)

    # --- 자동 갱신 ---
    if auto_refresh:
        time.sleep(refresh_interval)
        st.rerun()


if __name__ == "__main__":
    main()
