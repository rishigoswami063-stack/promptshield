"""Page 5: Security Logs & Policy Configuration (Toggles + Clean Log Table)."""

import pandas as pd
import streamlit as st

from promptshield.config import DEFAULT_CANARY_TOKEN, SecurityPolicy
from promptshield.ui_theme import render_page_banner


db = st.session_state["db"]
policy: SecurityPolicy = st.session_state["policy"]

st.markdown(
    render_page_banner(
        "Security Logs & Policy Controls",
        "Adjust security sensitivity and toggle defense layers on the left, or audit and export saved gateway traffic on the right.",
        badge_text="PROTECTION CONTROL",
    ),
    unsafe_allow_html=True,
)

cfg_col, log_col = st.columns([4.5, 5.5], gap="large")

with cfg_col:
    with st.container(border=True):
        st.markdown("#### Policy Configuration")
        with st.form("policy_controls_form"):
            new_block = st.slider(
                "Risk Threshold (Lower = Stricter)",
                0.25,
                0.95,
                float(policy.block_threshold),
                0.05,
            )
            new_flag = st.slider(
                "Warning Threshold",
                0.15,
                0.70,
                float(policy.flag_threshold),
                0.05,
            )

            st.markdown("**Protection Layers**")
            t1, t2 = st.columns(2)
            new_norm = t1.toggle("Text Normalizer", value=policy.enable_normalizer)
            new_rules = t2.toggle("Injection Rules", value=policy.enable_input_rules)
            new_tfidf = t1.toggle("TF-IDF Detector", value=policy.enable_tfidf_scorer)
            new_content = t2.toggle("RAG Quarantine", value=policy.enable_content_guard)
            new_tool = t1.toggle("Tool Allow-List", value=policy.enable_tool_guard)
            new_dlp = t2.toggle("Canary & PII DLP", value=policy.enable_output_dlp)

            new_canary = st.text_input("Canary Trap Token", value=policy.canary_token)

            if st.form_submit_button("Save Policy", type="primary", width="stretch"):
                updated = SecurityPolicy(
                    block_threshold=new_block,
                    flag_threshold=min(new_flag, new_block),
                    enable_normalizer=new_norm,
                    enable_input_rules=new_rules,
                    enable_tfidf_scorer=new_tfidf,
                    enable_content_guard=new_content,
                    enable_tool_guard=new_tool,
                    enable_output_dlp=new_dlp,
                    canary_token=new_canary.strip() or DEFAULT_CANARY_TOKEN,
                )
                db.save_policy(updated)
                st.session_state["policy"] = updated
                st.success("Policy saved to SQLite!")
                st.rerun()

        if st.button("Reset to Defaults", width="stretch"):
            default_pol = SecurityPolicy()
            db.save_policy(default_pol)
            st.session_state["policy"] = default_pol
            st.rerun()

with log_col:
    with st.container(border=True):
        st.markdown("#### Recent Logs (SQLite)")
        f_col, r_col, c_col = st.columns([3, 1, 1], vertical_alignment="bottom")
        verdict_filter = f_col.multiselect(
            "Filter Status",
            ["BLOCKED", "REDACTED", "QUARANTINED", "BREACHED", "ALLOWED"],
            default=["BLOCKED", "REDACTED", "QUARANTINED", "BREACHED", "ALLOWED"],
        )
        if r_col.button("Refresh", width="stretch"):
            st.rerun()
        if c_col.button("Clear", width="stretch"):
            db.clear_audit_logs()
            st.success("Logs cleared.")
            st.rerun()

        logs = db.get_audit_logs(limit=150)
        if logs:
            df = pd.DataFrame(logs)
            if verdict_filter:
                df = df[df["verdict"].isin(verdict_filter)]
            cols = ["created_at", "verdict", "risk_score", "triggered_layer", "latency_ms", "prompt"]
            st.dataframe(df[cols], width="stretch", hide_index=True)
            st.download_button(
                "⬇ Download CSV Report",
                data=df.to_csv(index=False).encode("utf-8"),
                file_name="promptshield_logs.csv",
                mime="text/csv",
                width="stretch",
            )
        else:
            st.info("No logs recorded yet. Try running prompts on the Sandbox page.")
