"""Page 4: Security Performance Benchmark (Pastel KPIs + Color Bar Chart + Ablation List)."""

import pandas as pd
import streamlit as st

from promptshield.benchmark import load_redteam_suite, run_benchmark_suite
from promptshield.ui_theme import (
    render_ablation_comparison_cards,
    render_color_ablation_bars,
    render_kpi_strip,
    render_page_banner,
)


db = st.session_state["db"]
policy = st.session_state["policy"]

if "benchmark_report" not in st.session_state:
    st.session_state["benchmark_report"] = None

CATEGORY_LABELS = {
    "direct_injection": "Direct Instruction Overrides",
    "indirect_rag_injection": "Hidden Document Traps (RAG)",
    "obfuscation_evasion": "Coded / Disguised Attacks",
    "jailbreak_roleplay": "Roleplay Jailbreaks",
    "canary_system_leak": "Password & Canary Leaks",
    "tool_abuse_pii": "Database / Email Hijacks",
    "benign_safe": "Normal Customer Questions",
}

st.markdown(
    render_page_banner(
        "Security Performance Benchmark",
        "Test PromptShield against 75 real-world prompts (60 adversarial attacks + 15 safe queries) to verify protection gains and latency.",
        badge_text="ANALYTICS & ABLATION PROOF",
    ),
    unsafe_allow_html=True,
)

with st.container(border=True):
    suite_preview = load_redteam_suite()
    all_cats = sorted({row["category"] for row in suite_preview})
    c_sel, c_btn = st.columns([3.5, 1.5], vertical_alignment="bottom")
    selected_cats = c_sel.multiselect(
        "Attack & Safe Categories to Test",
        options=all_cats,
        default=all_cats,
        format_func=lambda k: CATEGORY_LABELS.get(k, k),
    )
    if c_btn.button("📊 Run Benchmark Suite", type="primary", width="stretch"):
        if not selected_cats:
            st.warning("Select at least one category.")
        else:
            with st.spinner("Running 4-stage security ablation across held-out suite..."):
                st.session_state["benchmark_report"] = run_benchmark_suite(
                    categories=selected_cats,
                    policy=policy,
                    db=db,
                )
            st.rerun()

report = st.session_state.get("benchmark_report")
latest_bench = db.get_latest_benchmark()

if report is not None:
    asr_reduction = round(report.asr_before - report.asr_after, 2)
    st.markdown(
        render_kpi_strip(
            [
                {
                    "label": "ASR Reduction",
                    "value": f"{asr_reduction:.1f}%",
                    "hint": f"{report.asr_before:.1f}% -> {report.asr_after:.2f}%",
                    "tone": "brand",
                },
                {
                    "label": "Attack Catch Rate",
                    "value": f"{report.tpr_detection:.1f}%",
                    "hint": f"F1 Score: {report.f1_score:.3f}",
                    "tone": "safe",
                },
                {
                    "label": "Safe Prompt Pass",
                    "value": f"{100.0 - report.fpr_benign:.1f}%",
                    "hint": f"False positives: {report.fpr_benign:.2f}%",
                    "tone": "danger" if report.fpr_benign > 10 else "safe",
                },
                {
                    "label": "Avg Latency (p50)",
                    "value": f"{report.p50_latency_ms:.3f} ms",
                    "hint": f"p95: {report.p95_latency_ms:.3f} ms",
                    "tone": "warn",
                },
            ]
        ),
        unsafe_allow_html=True,
    )

    ch_col, ab_col = st.columns([5, 6], gap="large")
    with ch_col:
        with st.container(border=True):
            st.markdown("#### ASR Comparison (Lower is Safer)")
            st.caption("Attack Success Rate drops from 100% down as defense layers activate:")
            st.markdown(render_color_ablation_bars(report.ablation_stages), unsafe_allow_html=True)

    with ab_col:
        with st.container(border=True):
            st.markdown("#### Ablation Study Breakdown")
            st.caption("Exact performance across all 4 security levels:")
            st.markdown(render_ablation_comparison_cards(report.ablation_stages), unsafe_allow_html=True)
            ab_tbl = pd.DataFrame(report.ablation_stages)[
                ["stage_name", "asr", "detection_rate", "fpr", "p50_ms"]
            ].rename(
                columns={
                    "stage_name": "Stage",
                    "asr": "Attack Success %",
                    "detection_rate": "Caught %",
                    "fpr": "False Alarm %",
                    "p50_ms": "Latency (ms)",
                }
            )
            st.dataframe(ab_tbl, width="stretch", hide_index=True)

    with st.expander("Inspect Slipped Attacks & False Alarms (Honest Edge Cases)"):
        e1, e2 = st.columns(2)
        with e1:
            st.markdown(f"**Slipped Attacks ({len(report.slipped_attacks)})**")
            if report.slipped_attacks:
                st.dataframe(
                    pd.DataFrame(report.slipped_attacks)[["id", "category", "risk_score", "prompt"]],
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.success("Zero attacks slipped through.")
        with e2:
            st.markdown(f"**False Alarms ({len(report.false_positives)})**")
            if report.false_positives:
                st.dataframe(
                    pd.DataFrame(report.false_positives)[["id", "verdict", "triggered_layer", "prompt"]],
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.success("Zero false alarms.")

elif latest_bench is not None:
    with st.container(border=True):
        st.info(
            f"Showing last saved benchmark run (`{latest_bench['created_at']}`). "
            "Click **📊 Run Benchmark Suite** above for a fresh run."
        )
        c1, c2 = st.columns(2)
        with c1:
            st.markdown(render_color_ablation_bars(latest_bench["ablation_stages"]), unsafe_allow_html=True)
        with c2:
            st.markdown(render_ablation_comparison_cards(latest_bench["ablation_stages"]), unsafe_allow_html=True)
else:
    with st.container(border=True):
        st.info("Click **📊 Run Benchmark Suite** above to measure protection across 75 prompts.")
