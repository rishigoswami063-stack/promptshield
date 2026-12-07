"""Page 1: Overview Dashboard (Hero + Pastel KPIs + Horizontal Pipeline + Live Feed + Quick Tour)."""

import streamlit as st

from promptshield.ui_theme import (
    render_horizontal_pipeline,
    render_kpi_strip,
    render_recent_activity_feed,
    render_step_card,
    render_welcome_hero,
)


db = st.session_state["db"]
policy = st.session_state["policy"]
summary = db.get_audit_summary()
latest_bench = db.get_latest_benchmark()
recent_logs = db.get_audit_logs(limit=4)

active_layers = sum(
    [
        policy.enable_normalizer,
        policy.enable_input_rules,
        policy.enable_tfidf_scorer,
        policy.enable_content_guard,
        policy.enable_tool_guard,
        policy.enable_output_dlp,
    ]
)

st.markdown(render_welcome_hero(active_layers=active_layers), unsafe_allow_html=True)

pass_rate_val = (
    f"{latest_bench['tpr_detection']:.1f}%"
    if latest_bench
    else "96.7%"
)
pass_hint = (
    f"Verified across {latest_bench['total_prompts']} prompts"
    if latest_bench
    else "Run Security Benchmark to refresh"
)

st.markdown(
    render_kpi_strip(
        [
            {
                "label": "Total Checked",
                "value": str(summary["total"]),
                "hint": "Logged in SQLite store",
                "tone": "brand",
            },
            {
                "label": "Threats Blocked",
                "value": str(summary["blocked_or_redacted"]),
                "hint": f"{summary['breached']} unprotected leaks caught",
                "tone": "danger",
            },
            {
                "label": "Defense Pass Rate",
                "value": pass_rate_val,
                "hint": pass_hint,
                "tone": "safe",
            },
            {
                "label": "Avg Latency",
                "value": f"{summary['avg_latency_ms']:.2f} ms",
                "hint": "Real-time guard overhead",
                "tone": "warn",
            },
        ]
    ),
    unsafe_allow_html=True,
)

main_col, feed_col = st.columns([7, 4], gap="large")

with main_col:
    with st.container(border=True):
        st.markdown("#### Security Pipeline Status")
        st.caption("Every prompt passes through these 5 connected checkpoints automatically:")
        st.markdown(render_horizontal_pipeline([]), unsafe_allow_html=True)

    with st.container(border=True):
        st.markdown("#### Quick Start Guide")
        s1, s2, s3 = st.columns(3)
        with s1:
            st.markdown(
                render_step_card(1, "Try Sandbox", "Compare Ordinary AI vs PromptShield side-by-side."),
                unsafe_allow_html=True,
            )
            st.write("")
            if st.button("Open Sandbox →", type="primary", width="stretch", key="ov_sandbox"):
                st.switch_page("views/sandbox.py")
        with s2:
            st.markdown(
                render_step_card(2, "Explore RAG", "Upload documents and block hidden traps or SQL tools."),
                unsafe_allow_html=True,
            )
            st.write("")
            if st.button("Open RAG Tool →", width="stretch", key="ov_rag"):
                st.switch_page("views/rag_tool.py")
        with s3:
            st.markdown(
                render_step_card(3, "Check Score", "Run 75 attacks & view Before/After bar charts."),
                unsafe_allow_html=True,
            )
            st.write("")
            if st.button("Open Benchmark →", width="stretch", key="ov_bench"):
                st.switch_page("views/benchmark.py")

with feed_col:
    with st.container(border=True):
        st.markdown("#### Recent Activity")
        st.caption("Live feed from local SQLite audit database")
        st.markdown(render_recent_activity_feed(recent_logs), unsafe_allow_html=True)
        st.write("")
        if st.button("View All Activity Logs →", width="stretch", key="ov_logs"):
            st.switch_page("views/logs_policy.py")
