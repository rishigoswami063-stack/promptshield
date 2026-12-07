"""PromptShield AI Security Gateway — Multi-Page Streamlit Console.

Run locally:
    streamlit run app.py
"""

import os

import streamlit as st

from promptshield.database import PromptShieldDB
from promptshield.ui_theme import inject_theme_css, render_top_masthead


st.set_page_config(
    page_title="PromptShield | AI Security Gateway",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

inject_theme_css(st)


@st.cache_resource
def _get_db() -> PromptShieldDB:
    return PromptShieldDB()


db = _get_db()
st.session_state["db"] = db

if "policy" not in st.session_state:
    st.session_state["policy"] = db.load_policy()

# Define Multi-Page Navigation (Lakera / Cloudflare clean sidebar structure)
pages = [
    st.Page("views/overview.py", title="Home & Quick Guide", icon="🏠", default=True),
    st.Page("views/sandbox.py", title="Live Chat & Attack Demo", icon="🛡️"),
    st.Page("views/rag_tool.py", title="Document & Action Shield", icon="📄"),
    st.Page("views/benchmark.py", title="Security Score & Proof", icon="📊"),
    st.Page("views/logs_policy.py", title="Activity History & Settings", icon="🗄️"),
]
nav = st.navigation(pages)

# Persistent Sidebar AI Engine & Guard Posture
with st.sidebar:
    st.markdown("### AI Engine")
    engine_choice = st.radio(
        "Choose AI Chatbot Engine",
        ["Built-in Demo Bot (Fast & Offline)", "Live Google Gemini 2.5 Flash"],
        index=0,
        help="Built-in Demo Bot works offline with zero setup. Select Gemini if you have a free API key.",
    )
    use_live_llm = engine_choice.startswith("Live Google Gemini")

    gemini_key = ""
    if use_live_llm:
        env_key = os.getenv("GEMINI_API_KEY", "")
        if not env_key:
            try:
                env_key = st.secrets.get("GEMINI_API_KEY", "")
            except Exception:
                env_key = ""
        gemini_key = st.text_input(
            "Gemini API Key (Runtime Only)",
            value=env_key,
            type="password",
            placeholder="AIza... (optional)",
        )
        if not gemini_key:
            st.caption("No key entered — safely using Demo Bot.")

    st.session_state["use_live_llm"] = use_live_llm
    st.session_state["gemini_key"] = gemini_key

    st.divider()
    pol = st.session_state["policy"]
    active_count = sum(
        [
            pol.enable_normalizer,
            pol.enable_input_rules,
            pol.enable_tfidf_scorer,
            pol.enable_content_guard,
            pol.enable_tool_guard,
            pol.enable_output_dlp,
        ]
    )
    st.markdown("### Active Shield")
    st.progress(active_count / 6.0, text=f"{active_count}/6 Defense Layers ON")
    st.caption(f"Block Threshold: `{pol.block_threshold:.2f}`")

# Persistent Console Masthead
summary = db.get_audit_summary()
provider_label = "Gemini 2.5 Flash" if (use_live_llm and gemini_key) else "NovaAssist Demo AI"
st.markdown(
    render_top_masthead(
        provider=provider_label,
        mode="Protected",
        total_requests=summary["total"],
        blocked_or_redacted=summary["blocked_or_redacted"],
        avg_latency_ms=summary["avg_latency_ms"],
    ),
    unsafe_allow_html=True,
)

# Render active page
nav.run()
