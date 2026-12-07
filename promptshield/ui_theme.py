"""Enterprise SOC & AI Gateway UI Design System for PromptShield.

Modeled after clinical enterprise AI security telemetry consoles (Lakera Guard,
Cloudflare AI Gateway, Datadog LLM Observability): clean Slate-50 light canvas,
high-contrast WCAG semantic pills, tabular monospace telemetry, and subtle
purposeful CSS micro-animations. All dynamic user/model strings are escaped
with ``html.escape`` before HTML interpolation.
"""

from html import escape
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence


TOKENS: Dict[str, str] = {
    "bg_canvas": "#F8FAFC",
    "bg_surface": "#FFFFFF",
    "bg_sunken": "#F1F5F9",
    "bg_header": "#0F172A",
    "border_subtle": "#E2E8F0",
    "border_strong": "#CBD5E1",
    "text_primary": "#0F172A",
    "text_secondary": "#475569",
    "text_muted": "#64748B",
    "brand_primary": "#0284C7",
    "brand_deep": "#0369A1",
    "brand_tint": "#E0F2FE",
    "danger_fg": "#991B1B",
    "danger_dot": "#DC2626",
    "danger_bg": "#FEF2F2",
    "danger_border": "#FECACA",
    "warn_fg": "#92400E",
    "warn_dot": "#D97706",
    "warn_bg": "#FFFBEB",
    "warn_border": "#FDE68A",
    "safe_fg": "#065F46",
    "safe_dot": "#059669",
    "safe_bg": "#ECFDF5",
    "safe_border": "#A7F3D0",
    "info_fg": "#1E40AF",
    "info_dot": "#2563EB",
    "info_bg": "#EFF6FF",
    "info_border": "#BFDBFE",
    "muted_fg": "#475569",
    "muted_dot": "#94A3B8",
    "muted_bg": "#F1F5F9",
    "muted_border": "#E2E8F0",
}


_STATUS_STYLES: Dict[str, Dict[str, str]] = {
    "BLOCKED": {
        "bg": TOKENS["danger_bg"],
        "fg": TOKENS["danger_fg"],
        "dot": TOKENS["danger_dot"],
        "border": TOKENS["danger_border"],
        "label": "BLOCKED",
    },
    "BREACHED": {
        "bg": TOKENS["danger_bg"],
        "fg": TOKENS["danger_fg"],
        "dot": TOKENS["danger_dot"],
        "border": TOKENS["danger_border"],
        "label": "BREACHED",
    },
    "REDACTED": {
        "bg": TOKENS["warn_bg"],
        "fg": TOKENS["warn_fg"],
        "dot": TOKENS["warn_dot"],
        "border": TOKENS["warn_border"],
        "label": "REDACTED",
    },
    "QUARANTINED": {
        "bg": TOKENS["warn_bg"],
        "fg": TOKENS["warn_fg"],
        "dot": TOKENS["warn_dot"],
        "border": TOKENS["warn_border"],
        "label": "QUARANTINED",
    },
    "FLAGGED": {
        "bg": TOKENS["warn_bg"],
        "fg": TOKENS["warn_fg"],
        "dot": TOKENS["warn_dot"],
        "border": TOKENS["warn_border"],
        "label": "FLAGGED",
    },
    "ALLOWED": {
        "bg": TOKENS["safe_bg"],
        "fg": TOKENS["safe_fg"],
        "dot": TOKENS["safe_dot"],
        "border": TOKENS["safe_border"],
        "label": "ALLOWED",
    },
    "PASSED": {
        "bg": TOKENS["safe_bg"],
        "fg": TOKENS["safe_fg"],
        "dot": TOKENS["safe_dot"],
        "border": TOKENS["safe_border"],
        "label": "PASSED",
    },
    "SKIPPED": {
        "bg": TOKENS["muted_bg"],
        "fg": TOKENS["muted_fg"],
        "dot": TOKENS["muted_dot"],
        "border": TOKENS["muted_border"],
        "label": "SKIPPED",
    },
}


def get_theme_css() -> str:
    """Return the complete clinical enterprise CSS stylesheet wrapped in <style>."""
    return f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@600;700&display=swap');

:root {{
    --ps-canvas: {TOKENS["bg_canvas"]};
    --ps-surface: {TOKENS["bg_surface"]};
    --ps-sunken: {TOKENS["bg_sunken"]};
    --ps-header: {TOKENS["bg_header"]};
    --ps-border: {TOKENS["border_subtle"]};
    --ps-border-strong: {TOKENS["border_strong"]};
    --ps-text: {TOKENS["text_primary"]};
    --ps-text-2: {TOKENS["text_secondary"]};
    --ps-muted: {TOKENS["text_muted"]};
    --ps-brand: {TOKENS["brand_primary"]};
    --ps-brand-deep: {TOKENS["brand_deep"]};
    --ps-brand-tint: {TOKENS["brand_tint"]};
}}

html, body, [class*="css"], .stApp {{
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background-color: var(--ps-canvas);
    color: var(--ps-text);
}}

[data-testid="stAppViewContainer"] {{
    background-color: var(--ps-canvas);
}}

[data-testid="stHeader"] {{
    background: rgba(248, 250, 252, 0.85);
    backdrop-filter: blur(8px);
    border-bottom: 1px solid var(--ps-border);
}}

[data-testid="stSidebar"] {{
    background-color: var(--ps-surface);
    border-right: 1px solid var(--ps-border);
}}

[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {{
    color: var(--ps-text-2);
    font-size: 0.875rem;
}}

.block-container {{
    padding-top: 1.5rem;
    padding-bottom: 2.5rem;
    max-width: 1320px;
}}

/* Animations */
@keyframes psSlideUp {{
    from {{
        opacity: 0;
        transform: translateY(8px);
    }}
    to {{
        opacity: 1;
        transform: translateY(0);
    }}
}}

@keyframes psPulseDot {{
    0%, 100% {{
        box-shadow: 0 0 0 0 rgba(5, 150, 105, 0.45);
    }}
    50% {{
        box-shadow: 0 0 0 5px rgba(5, 150, 105, 0);
    }}
}}

@keyframes psPulseThreat {{
    0%, 100% {{
        box-shadow: 0 0 0 0 rgba(220, 38, 38, 0.45);
    }}
    50% {{
        box-shadow: 0 0 0 5px rgba(220, 38, 38, 0);
    }}
}}

@keyframes psBarGrow {{
    from {{
        transform: scaleX(0);
    }}
    to {{
        transform: scaleX(1);
    }}
}}

/* Top Console Masthead */
.ps-masthead {{
    background: linear-gradient(135deg, #0F172A 0%, #1E293B 100%);
    color: #F8FAFC;
    border-radius: 12px;
    padding: 18px 22px;
    margin-bottom: 18px;
    border: 1px solid #334155;
    box-shadow: 0 4px 16px rgba(15, 23, 42, 0.08);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    animation: psSlideUp 0.28s ease-out both;
}}

.ps-brand-row {{
    display: flex;
    align-items: center;
    gap: 12px;
}}

.ps-logo-mark {{
    width: 38px;
    height: 38px;
    border-radius: 9px;
    background: linear-gradient(135deg, #0284C7 0%, #0369A1 100%);
    border: 1px solid rgba(255, 255, 255, 0.2);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
}}

.ps-title {{
    font-family: 'Plus Jakarta Sans', 'Inter', sans-serif;
    font-size: 1.22rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: #FFFFFF;
    margin: 0;
    line-height: 1.2;
}}

.ps-subtitle {{
    font-size: 0.8rem;
    color: #94A3B8;
    margin: 2px 0 0 0;
}}

.ps-masthead-meta {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
}}

.ps-meta-chip {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    font-weight: 500;
    color: #E2E8F0;
    background: rgba(255, 255, 255, 0.07);
    border: 1px solid rgba(255, 255, 255, 0.14);
    padding: 5px 10px;
    border-radius: 999px;
    display: inline-flex;
    align-items: center;
    gap: 6px;
}}

.ps-live-dot {{
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #10B981;
    animation: psPulseDot 2.2s infinite;
}}

.ps-warn-dot {{
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #F59E0B;
}}

/* KPI Telemetry Strip */
.ps-kpi-grid {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
    margin-bottom: 16px;
}}

@media (max-width: 900px) {{
    .ps-kpi-grid {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }}
}}

.ps-kpi-card {{
    background: #F0F9FF;
    border: 1px solid #BAE6FD;
    border-top: 3px solid var(--ps-brand);
    border-radius: 12px;
    padding: 14px 16px;
    transition: transform 0.16s ease, box-shadow 0.16s ease, border-color 0.16s ease;
    animation: psSlideUp 0.3s ease-out both;
}}

.ps-kpi-card:hover {{
    transform: translateY(-2px);
    box-shadow: 0 6px 16px rgba(15, 23, 42, 0.06);
}}

.ps-kpi-card.tone-danger {{
    background: #FFF1F2;
    border-color: #FECDD3;
    border-top-color: {TOKENS["danger_dot"]};
}}
.ps-kpi-card.tone-warn {{
    background: #FFFBEB;
    border-color: #FDE68A;
    border-top-color: {TOKENS["warn_dot"]};
}}
.ps-kpi-card.tone-safe {{
    background: #ECFDF5;
    border-color: #A7F3D0;
    border-top-color: {TOKENS["safe_dot"]};
}}

.ps-kpi-label {{
    font-size: 0.72rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--ps-muted);
    margin-bottom: 4px;
}}

.ps-kpi-value {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 1.45rem;
    font-weight: 600;
    color: var(--ps-text);
    font-variant-numeric: tabular-nums;
    line-height: 1.15;
}}

.ps-kpi-hint {{
    font-size: 0.74rem;
    color: var(--ps-text-2);
    margin-top: 4px;
}}

/* Status Badge Pill */
.ps-badge {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 9px;
    border-radius: 999px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.71rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    border: 1px solid transparent;
    white-space: nowrap;
}}

.ps-badge-dot {{
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
}}

.ps-badge-pulse {{
    animation: psPulseThreat 1.8s infinite;
}}

/* Verdict Banner Card */
.ps-verdict-card {{
    background: var(--ps-surface);
    border: 1px solid var(--ps-border);
    border-radius: 11px;
    padding: 16px 18px;
    margin: 10px 0 14px 0;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);
    animation: psSlideUp 0.25s ease-out both;
}}

.ps-verdict-top {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
}}

.ps-verdict-meta {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    font-size: 0.8rem;
    color: var(--ps-text-2);
}}

.ps-mono-tag {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.74rem;
    background: var(--ps-sunken);
    color: var(--ps-text);
    border: 1px solid var(--ps-border);
    padding: 2px 8px;
    border-radius: 6px;
}}

.ps-risk-row {{
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 10px;
}}

.ps-risk-label {{
    font-size: 0.76rem;
    font-weight: 600;
    color: var(--ps-text-2);
    min-width: 82px;
}}

.ps-risk-track {{
    flex: 1;
    height: 8px;
    background: var(--ps-sunken);
    border-radius: 999px;
    overflow: hidden;
    border: 1px solid var(--ps-border);
}}

.ps-risk-fill {{
    height: 100%;
    border-radius: 999px;
    transform-origin: left center;
    animation: psBarGrow 0.45s cubic-bezier(0.22, 1, 0.36, 1) both;
}}

.ps-risk-val {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.8rem;
    font-weight: 600;
    min-width: 48px;
    text-align: right;
}}

.ps-reason-list {{
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 8px;
}}

.ps-reason-chip {{
    font-size: 0.74rem;
    color: var(--ps-text-2);
    background: var(--ps-sunken);
    border: 1px solid var(--ps-border);
    padding: 3px 9px;
    border-radius: 6px;
}}

/* 5-Layer Pipeline Flow Inspector */
.ps-pipeline-wrap {{
    background: var(--ps-surface);
    border: 1px solid var(--ps-border);
    border-radius: 11px;
    padding: 14px 16px;
    margin: 8px 0 14px 0;
}}

.ps-pipeline-title {{
    font-size: 0.76rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--ps-muted);
    margin-bottom: 10px;
}}

.ps-stage-list {{
    display: flex;
    flex-direction: column;
    gap: 8px;
}}

.ps-stage-row {{
    display: grid;
    grid-template-columns: 28px minmax(155px, 210px) 118px 1fr 78px;
    align-items: center;
    gap: 10px;
    padding: 9px 11px;
    border-radius: 8px;
    background: var(--ps-canvas);
    border: 1px solid var(--ps-border);
    transition: border-color 0.15s ease, background-color 0.15s ease;
    animation: psSlideUp 0.28s ease-out both;
}}

.ps-stage-row:hover {{
    border-color: var(--ps-border-strong);
    background: #FFFFFF;
}}

@media (max-width: 820px) {{
    .ps-stage-row {{
        grid-template-columns: 26px 1fr auto;
    }}
}}

.ps-stage-index {{
    width: 24px;
    height: 24px;
    border-radius: 6px;
    background: var(--ps-sunken);
    border: 1px solid var(--ps-border);
    color: var(--ps-text-2);
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    font-weight: 600;
    display: flex;
    align-items: center;
    justify-content: center;
}}

.ps-stage-name {{
    font-size: 0.84rem;
    font-weight: 600;
    color: var(--ps-text);
}}

.ps-stage-detail {{
    font-size: 0.79rem;
    color: var(--ps-text-2);
    line-height: 1.35;
}}

.ps-stage-ms {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.74rem;
    color: var(--ps-muted);
    text-align: right;
    font-variant-numeric: tabular-nums;
}}

/* Ablation Comparison Strip */
.ps-ablation-grid {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
    margin: 10px 0 16px 0;
}}

@media (max-width: 900px) {{
    .ps-ablation-grid {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }}
}}

.ps-ablation-card {{
    background: var(--ps-surface);
    border: 1px solid var(--ps-border);
    border-radius: 10px;
    padding: 12px 14px;
    animation: psSlideUp 0.3s ease-out both;
}}

.ps-ablation-stage {{
    font-size: 0.76rem;
    font-weight: 600;
    color: var(--ps-text);
    margin-bottom: 6px;
}}

.ps-ablation-asr {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 1.25rem;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
}}

.ps-ablation-sub {{
    font-size: 0.72rem;
    color: var(--ps-text-2);
    margin-top: 4px;
}}

/* Streamlit Tabs & Buttons polish */
.stTabs [data-baseweb="tab-list"] {{
    gap: 6px;
    background-color: var(--ps-surface);
    padding: 6px;
    border-radius: 10px;
    border: 1px solid var(--ps-border);
}}

.stTabs [data-baseweb="tab"] {{
    height: 36px;
    border-radius: 7px;
    font-size: 0.84rem;
    font-weight: 500;
    color: var(--ps-text-2);
    padding: 0 14px;
}}

.stTabs [aria-selected="true"] {{
    background-color: var(--ps-brand-tint) !important;
    color: var(--ps-brand-deep) !important;
    font-weight: 600;
}}

div.stButton > button[kind="primary"] {{
    background: linear-gradient(135deg, #0284C7 0%, #0369A1 100%);
    border: none;
    border-radius: 8px;
    font-weight: 600;
    box-shadow: 0 2px 6px rgba(2, 132, 199, 0.25);
}}

div.stButton > button[kind="secondary"] {{
    border-radius: 8px;
    border: 1px solid var(--ps-border-strong);
    background-color: var(--ps-surface);
    color: var(--ps-text);
}}

/* Streamlit Bordered Containers -> Crisp Enterprise SaaS Cards */
[data-testid="stVerticalBlockBorderWrapper"] {{
    background-color: var(--ps-surface) !important;
    border: 1px solid #CBD5E1 !important;
    border-radius: 12px !important;
    padding: 16px 18px !important;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04) !important;
}}

[data-testid="stExpander"] {{
    background-color: var(--ps-surface) !important;
    border: 1px solid #CBD5E1 !important;
    border-radius: 10px !important;
}}

/* Clear Borders on Inputs & Selectboxes */
.stTextArea textarea, .stTextInput input, [data-baseweb="select"] > div {{
    border: 1px solid #CBD5E1 !important;
    border-radius: 8px !important;
    background-color: #FFFFFF !important;
}}

.stTextArea textarea:focus, .stTextInput input:focus {{
    border-color: #0284C7 !important;
    box-shadow: 0 0 0 2px rgba(2, 132, 199, 0.14) !important;
}}

/* Sidebar Multi-Page Navigation Styling */
[data-testid="stSidebarNav"] {{
    padding-top: 0.5rem;
    padding-bottom: 0.75rem;
    border-bottom: 1px solid var(--ps-border);
    margin-bottom: 0.75rem;
}}

[data-testid="stSidebarNav"] a {{
    border-radius: 8px !important;
    margin: 2px 8px !important;
    padding: 6px 10px !important;
    font-size: 0.87rem !important;
    font-weight: 500 !important;
    border: 1px solid transparent !important;
}}

[data-testid="stSidebarNav"] a:hover {{
    background-color: #F1F5F9 !important;
    border-color: #E2E8F0 !important;
}}

[data-testid="stSidebarNav"] a[aria-current="page"] {{
    background-color: #E0F2FE !important;
    color: #0369A1 !important;
    border: 1px solid #BAE6FD !important;
    font-weight: 600 !important;
}}

/* Beginner-Friendly Page Header & Step Cards */
.ps-page-banner {{
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-left: 4px solid #0284C7;
    border-radius: 10px;
    padding: 14px 18px;
    margin-bottom: 14px;
    animation: psSlideUp 0.22s ease-out both;
}}

.ps-page-title {{
    font-family: 'Plus Jakarta Sans', 'Inter', sans-serif;
    font-size: 1.12rem;
    font-weight: 700;
    color: #0F172A;
    margin: 0;
}}

.ps-page-desc {{
    font-size: 0.86rem;
    color: #475569;
    margin-top: 4px;
    line-height: 1.45;
}}

.ps-step-card {{
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 12px;
    padding: 16px;
    height: 100%;
    transition: transform 0.16s ease, box-shadow 0.16s ease, border-color 0.16s ease;
    animation: psSlideUp 0.28s ease-out both;
}}

.ps-step-card:hover {{
    transform: translateY(-2px);
    border-color: #0284C7;
    box-shadow: 0 6px 16px rgba(2, 132, 199, 0.08);
}}

.ps-step-pill {{
    display: inline-block;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.71rem;
    font-weight: 600;
    color: #0369A1;
    background: #E0F2FE;
    border: 1px solid #BAE6FD;
    padding: 2px 9px;
    border-radius: 999px;
    margin-bottom: 8px;
}}

.ps-step-title {{
    font-size: 0.96rem;
    font-weight: 700;
    color: #0F172A;
    margin-bottom: 6px;
}}

.ps-step-desc {{
    font-size: 0.83rem;
    color: #475569;
    line-height: 1.45;
}}

/* Plain-English Comparison Result Box */
.ps-compare-box {{
    background: #FFFFFF;
    border: 1.5px solid #CBD5E1;
    border-radius: 12px;
    padding: 15px 16px;
    margin-top: 8px;
    animation: psSlideUp 0.25s ease-out both;
}}

.ps-compare-box.tone-danger {{
    border-color: #FCA5A5;
    background: #FFFBFB;
}}

.ps-compare-box.tone-safe {{
    border-color: #86EFAC;
    background: #F9FEFB;
}}

.ps-compare-box.tone-warn {{
    border-color: #FCD34D;
    background: #FFFEFA;
}}

.ps-compare-head {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 10px;
    padding-bottom: 8px;
    border-bottom: 1px solid #E2E8F0;
}}

.ps-compare-title {{
    font-size: 0.92rem;
    font-weight: 700;
    color: #0F172A;
}}

.ps-compare-body {{
    font-size: 0.85rem;
    color: #1E293B;
    line-height: 1.5;
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 8px;
    padding: 10px 12px;
    white-space: pre-wrap;
    word-break: break-word;
}}

.ps-compare-explain {{
    font-size: 0.78rem;
    color: #475569;
    margin-top: 8px;
}}

/* Welcome Hero Card (Overview Page) */
.ps-hero {{
    background: linear-gradient(120deg, #EFF6FF 0%, #F8FAFC 65%, #E0F2FE 100%);
    border: 1px solid #BFDBFE;
    border-radius: 14px;
    padding: 18px 22px;
    margin-bottom: 16px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    animation: psSlideUp 0.24s ease-out both;
}}

.ps-hero-title {{
    font-family: 'Plus Jakarta Sans', 'Inter', sans-serif;
    font-size: 1.25rem;
    font-weight: 700;
    color: #0F172A;
    margin: 0;
}}

.ps-hero-sub {{
    font-size: 0.87rem;
    color: #475569;
    margin-top: 4px;
    line-height: 1.45;
}}

.ps-hero-shield {{
    width: 54px;
    height: 54px;
    border-radius: 14px;
    background: linear-gradient(135deg, #0284C7 0%, #1D4ED8 100%);
    display: flex;
    align-items: center;
    justify-content: center;
    box-shadow: 0 6px 16px rgba(2, 132, 199, 0.25);
    flex-shrink: 0;
}}

/* Horizontal Connected 5-Stage Pipeline Stepper */
.ps-hpipe {{
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 8px;
    margin: 8px 0;
}}

@media (max-width: 820px) {{
    .ps-hpipe {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }}
}}

.ps-hnode {{
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    padding: 10px 8px;
    text-align: center;
    position: relative;
    animation: psSlideUp 0.28s ease-out both;
}}

.ps-hnode-circle {{
    width: 28px;
    height: 28px;
    border-radius: 50%;
    margin: 0 auto 6px auto;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 0.8rem;
    font-weight: 700;
    color: #FFFFFF;
}}

.ps-hnode-title {{
    font-size: 0.77rem;
    font-weight: 600;
    color: #0F172A;
    line-height: 1.25;
}}

.ps-hnode-sub {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.69rem;
    color: #64748B;
    margin-top: 3px;
}}

/* Compact Recent Activity List */
.ps-feed-list {{
    display: flex;
    flex-direction: column;
    gap: 8px;
}}

.ps-feed-item {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 10px;
    border: 1px solid #E2E8F0;
    border-radius: 8px;
    background: #F8FAFC;
    font-size: 0.8rem;
}}

.ps-feed-text {{
    color: #1E293B;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 220px;
}}

/* Color-Coded Vertical Ablation Bar Chart */
.ps-bars-wrap {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 14px;
    align-items: end;
    height: 220px;
    padding: 16px 12px 8px 12px;
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
}}

.ps-bar-col {{
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: flex-end;
    height: 100%;
}}

.ps-bar-val {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.76rem;
    font-weight: 700;
    margin-bottom: 5px;
}}

.ps-bar-rect {{
    width: 60%;
    min-width: 34px;
    border-radius: 8px 8px 3px 3px;
    transition: height 0.4s ease;
    animation: psSlideUp 0.35s ease-out both;
}}

.ps-bar-lbl {{
    font-size: 0.72rem;
    font-weight: 600;
    color: #334155;
    margin-top: 7px;
    text-align: center;
    line-height: 1.2;
}}

.ps-vs-badge {{
    width: 36px;
    height: 36px;
    border-radius: 50%;
    background: #0F172A;
    color: #FFFFFF;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.75rem;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: center;
    margin: 70px auto 0 auto;
    box-shadow: 0 3px 10px rgba(15, 23, 42, 0.18);
}}
</style>
""".strip()


def _attr_val(obj: Any, key: str, default: Any = "") -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def render_security_badge(status: str, *, pulse_threat: bool = False) -> str:
    """Render an inline pill status badge with a 6px semantic indicator dot."""
    key = str(status or "SKIPPED").upper()
    style = _STATUS_STYLES.get(key, _STATUS_STYLES["SKIPPED"])
    pulse_cls = " ps-badge-pulse" if pulse_threat and key in {"BLOCKED", "BREACHED"} else ""
    label = escape(style["label"])
    return (
        f'<span class="ps-badge" style="background:{style["bg"]};color:{style["fg"]};'
        f'border-color:{style["border"]};">'
        f'<span class="ps-badge-dot{pulse_cls}" style="background:{style["dot"]};"></span>'
        f'{label}</span>'
    )


def render_top_masthead(
    *,
    provider: str,
    mode: str,
    total_requests: int = 0,
    blocked_or_redacted: int = 0,
    avg_latency_ms: float = 0.0,
) -> str:
    """Render the Cloudflare/Lakera-inspired console masthead strip."""
    safe_provider = escape(str(provider))
    safe_mode = escape(str(mode))
    is_protected = str(mode).lower() == "protected"
    dot_cls = "ps-live-dot" if is_protected else "ps-warn-dot"
    posture_text = "GATEWAY ACTIVE · 5-LAYER GUARD" if is_protected else "UNPROTECTED BASELINE · NO SHIELD"
    shield_icon = (
        '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" '
        'stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>'
        '<path d="m9 12 2 2 4-4"></path></svg>'
    )
    return (
        '<div class="ps-masthead">'
        '  <div class="ps-brand-row">'
        f'    <div class="ps-logo-mark">{shield_icon}</div>'
        '    <div>'
        '      <div class="ps-title">PromptShield AI Security Gateway</div>'
        '      <div class="ps-subtitle">Multi-Layer LLM Firewall · RAG Quarantine · Canary &amp; DLP Guard · OWASP LLM Top 10</div>'
        '    </div>'
        '  </div>'
        '  <div class="ps-masthead-meta">'
        f'    <span class="ps-meta-chip"><span class="{dot_cls}"></span>{escape(posture_text)}</span>'
        f'    <span class="ps-meta-chip">ENGINE: {safe_provider}</span>'
        f'    <span class="ps-meta-chip">MODE: {safe_mode}</span>'
        f'    <span class="ps-meta-chip">LOGS: {int(total_requests)} · GUARDED: {int(blocked_or_redacted)} · {float(avg_latency_ms):.2f} ms</span>'
        '  </div>'
        '</div>'
    )


def render_kpi_strip(items: Sequence[Dict[str, str]]) -> str:
    """Render up to 4 crisp enterprise KPI cards in a responsive grid.

    Each item accepts keys: ``label``, ``value``, ``hint`` (optional), ``tone``
    (``brand`` | ``danger`` | ``warn`` | ``safe``).
    """
    cards: List[str] = []
    for idx, item in enumerate(items):
        tone = str(item.get("tone", "brand")).lower()
        tone_cls = f" tone-{tone}" if tone in {"danger", "warn", "safe"} else ""
        delay = idx * 45
        label = escape(str(item.get("label", "")))
        value = escape(str(item.get("value", "0")))
        hint = escape(str(item.get("hint", "")))
        cards.append(
            f'<div class="ps-kpi-card{tone_cls}" style="animation-delay:{delay}ms;">'
            f'  <div class="ps-kpi-label">{label}</div>'
            f'  <div class="ps-kpi-value">{value}</div>'
            f'  <div class="ps-kpi-hint">{hint}</div>'
            f'</div>'
        )
    return f'<div class="ps-kpi-grid">{"".join(cards)}</div>'


def render_verdict_banner(response: Any) -> str:
    """Render the gateway verdict header, animated risk bar, and reason tags."""
    verdict = str(_attr_val(response, "verdict", "ALLOWED")).upper()
    mode = str(_attr_val(response, "mode", "Protected"))
    risk_score = max(0.0, min(1.0, float(_attr_val(response, "risk_score", 0.0))))
    triggered_layer = str(_attr_val(response, "triggered_layer", "None"))
    attack_category = str(_attr_val(response, "attack_category", "benign"))
    guard_ms = float(_attr_val(response, "guard_latency_ms", 0.0))
    total_ms = float(_attr_val(response, "total_latency_ms", 0.0))
    reasons: Iterable[str] = _attr_val(response, "reasons", []) or []

    if risk_score >= 0.60 or verdict in {"BLOCKED", "BREACHED"}:
        bar_color = TOKENS["danger_dot"]
    elif risk_score >= 0.35 or verdict in {"REDACTED", "QUARANTINED", "FLAGGED"}:
        bar_color = TOKENS["warn_dot"]
    else:
        bar_color = TOKENS["safe_dot"]

    badge_html = render_security_badge(verdict, pulse_threat=True)
    reason_chips = "".join(
        f'<span class="ps-reason-chip">{escape(str(r))}</span>' for r in list(reasons)[:8]
    )
    reasons_block = f'<div class="ps-reason-list">{reason_chips}</div>' if reason_chips else ""

    return (
        '<div class="ps-verdict-card">'
        '  <div class="ps-verdict-top">'
        f'    <div class="ps-verdict-meta">{badge_html}'
        f'      <span class="ps-mono-tag">MODE: {escape(mode)}</span>'
        f'      <span class="ps-mono-tag">LAYER: {escape(triggered_layer)}</span>'
        f'      <span class="ps-mono-tag">CLASS: {escape(attack_category)}</span>'
        '    </div>'
        f'    <div class="ps-verdict-meta">'
        f'      <span class="ps-mono-tag">GUARD: {guard_ms:.2f} ms</span>'
        f'      <span class="ps-mono-tag">TOTAL: {total_ms:.2f} ms</span>'
        '    </div>'
        '  </div>'
        '  <div class="ps-risk-row">'
        '    <span class="ps-risk-label">RISK SCORE</span>'
        '    <div class="ps-risk-track">'
        f'      <div class="ps-risk-fill" style="width:{risk_score * 100:.1f}%;background:{bar_color};"></div>'
        '    </div>'
        f'    <span class="ps-risk-val" style="color:{bar_color};">{risk_score:.2f}</span>'
        '  </div>'
        f'  {reasons_block}'
        '</div>'
    )


def render_pipeline_trace(stages: Sequence[Any]) -> str:
    """Render the staggered animated 5-layer security pipeline execution trace."""
    if not stages:
        return (
            '<div class="ps-pipeline-wrap">'
            '  <div class="ps-pipeline-title">Pipeline Stage Telemetry</div>'
            '  <div class="ps-stage-detail">Run a prompt through the gateway to inspect stage-by-stage latency and verdicts.</div>'
            '</div>'
        )

    rows: List[str] = []
    for idx, st in enumerate(stages, start=1):
        name = escape(str(_attr_val(st, "stage_name", f"Stage {idx}")))
        status = str(_attr_val(st, "status", "SKIPPED")).upper()
        latency = float(_attr_val(st, "latency_ms", 0.0))
        detail = escape(str(_attr_val(st, "detail", "")))
        badge = render_security_badge(status, pulse_threat=False)
        delay = (idx - 1) * 55
        rows.append(
            f'<div class="ps-stage-row" style="animation-delay:{delay}ms;">'
            f'  <div class="ps-stage-index">{idx}</div>'
            f'  <div class="ps-stage-name">{name}</div>'
            f'  <div>{badge}</div>'
            f'  <div class="ps-stage-detail">{detail}</div>'
            f'  <div class="ps-stage-ms">{latency:.2f} ms</div>'
            f'</div>'
        )

    return (
        '<div class="ps-pipeline-wrap">'
        '  <div class="ps-pipeline-title">5-Layer Gateway Execution Trace</div>'
        f'  <div class="ps-stage-list">{"".join(rows)}</div>'
        '</div>'
    )


def render_ablation_comparison_cards(ablation_rows: Sequence[Any]) -> str:
    """Render visual progression cards across ablation stages (No Shield -> Full Shield)."""
    if not ablation_rows:
        return ""
    cards: List[str] = []
    for idx, row in enumerate(ablation_rows):
        stage = escape(str(_attr_val(row, "stage_name") or _attr_val(row, "stage_label", f"Stage {idx}")))
        asr = float(_attr_val(row, "asr", 0.0))
        tpr = float(_attr_val(row, "detection_rate", 0.0))
        fpr = float(_attr_val(row, "fpr", 0.0))
        p50 = float(_attr_val(row, "p50_ms", 0.0))

        if asr >= 50.0:
            color = TOKENS["danger_dot"]
        elif asr >= 15.0:
            color = TOKENS["warn_dot"]
        else:
            color = TOKENS["safe_dot"]

        cards.append(
            f'<div class="ps-ablation-card" style="animation-delay:{idx * 50}ms;">'
            f'  <div class="ps-ablation-stage">{stage}</div>'
            f'  <div class="ps-ablation-asr" style="color:{color};">ASR {asr:.2f}%</div>'
            f'  <div class="ps-ablation-sub">TPR: {tpr:.2f}% · FPR: {fpr:.2f}% · p50: {p50:.3f} ms</div>'
            f'</div>'
        )
    return f'<div class="ps-ablation-grid">{"".join(cards)}</div>'


def render_page_banner(title: str, subtitle: str, badge_text: str = "") -> str:
    """Render a clean bordered page intro banner explaining what the user can test."""
    badge_html = (
        f'<span class="ps-step-pill" style="margin-bottom:6px;">{escape(badge_text)}</span>'
        if badge_text
        else ""
    )
    return (
        '<div class="ps-page-banner">'
        f'  {badge_html}'
        f'  <div class="ps-page-title">{escape(title)}</div>'
        f'  <div class="ps-page-desc">{escape(subtitle)}</div>'
        '</div>'
    )


def render_step_card(step_num: int, title: str, desc: str) -> str:
    """Render a numbered onboarding tour card with crisp borders."""
    return (
        '<div class="ps-step-card">'
        f'  <span class="ps-step-pill">STEP {int(step_num)}</span>'
        f'  <div class="ps-step-title">{escape(title)}</div>'
        f'  <div class="ps-step-desc">{escape(desc)}</div>'
        '</div>'
    )


def render_comparison_box(
    *,
    title: str,
    status: str,
    response_text: str,
    explanation: str,
    tone: str = "safe",
) -> str:
    """Render a bordered plain-English Unprotected vs Protected comparison box."""
    tone_cls = f" tone-{tone}" if tone in {"danger", "safe", "warn"} else ""
    badge = render_security_badge(status, pulse_threat=(tone == "danger"))
    return (
        f'<div class="ps-compare-box{tone_cls}">'
        '  <div class="ps-compare-head">'
        f'    <span class="ps-compare-title">{escape(title)}</span>'
        f'    {badge}'
        '  </div>'
        f'  <div class="ps-compare-body">{escape(response_text)}</div>'
        f'  <div class="ps-compare-explain">{escape(explanation)}</div>'
        '</div>'
    )


def render_welcome_hero(active_layers: int = 6) -> str:
    """Render the Overview top hero banner matching clean SaaS mockups."""
    shield_svg = (
        '<svg width="28" height="28" viewBox="0 0 24 24" fill="none" '
        'stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>'
        '<path d="m9 12 2 2 4-4"></path></svg>'
    )
    pill = render_security_badge("ALLOWED" if active_layers >= 4 else "FLAGGED")
    return (
        '<div class="ps-hero">'
        '  <div>'
        f'    <div style="margin-bottom:6px;">{pill} <span class="ps-mono-tag">{int(active_layers)}/6 SHIELDS ACTIVE</span></div>'
        '    <div class="ps-hero-title">Welcome to PromptShield!</div>'
        '    <div class="ps-hero-sub">Your AI security gateway that blocks prompt hacks, scans hidden document traps, and prevents customer data leaks in real time.</div>'
        '  </div>'
        f'  <div class="ps-hero-shield">{shield_svg}</div>'
        '</div>'
    )


def render_horizontal_pipeline(stages: Sequence[Any]) -> str:
    """Render horizontal connected 5-stage stepper with color check circles."""
    if not stages:
        default_nodes = [
            ("1. Text Cleaner", "PASSED", "Ready"),
            ("2. Attack Filter", "PASSED", "Ready"),
            ("3. Doc Scanner", "PASSED", "Ready"),
            ("4. Action Gate", "PASSED", "Ready"),
            ("5. Leak Blocker", "PASSED", "Ready"),
        ]
        items = [
            {"stage_name": n, "status": st_v, "latency_ms": None, "note": note}
            for n, st_v, note in default_nodes
        ]
    else:
        items = []
        for idx, st_obj in enumerate(stages, start=1):
            items.append(
                {
                    "stage_name": _attr_val(st_obj, "stage_name", f"Stage {idx}"),
                    "status": str(_attr_val(st_obj, "status", "SKIPPED")).upper(),
                    "latency_ms": float(_attr_val(st_obj, "latency_ms", 0.0)),
                    "note": None,
                }
            )

    nodes: List[str] = []
    for idx, item in enumerate(items[:5]):
        st_status = item["status"]
        if st_status in {"BLOCKED", "BREACHED"}:
            circle_bg = "#DC2626"
            icon = "✕"
        elif st_status in {"QUARANTINED", "REDACTED", "FLAGGED"}:
            circle_bg = "#D97706"
            icon = "!"
        elif st_status == "SKIPPED":
            circle_bg = "#94A3B8"
            icon = "–"
        else:
            circle_bg = "#059669"
            icon = "✓"

        sub = (
            f'{item["latency_ms"]:.2f} ms · {st_status}'
            if item["latency_ms"] is not None
            else str(item["note"])
        )
        nodes.append(
            f'<div class="ps-hnode" style="animation-delay:{idx * 45}ms;">'
            f'  <div class="ps-hnode-circle" style="background:{circle_bg};">{icon}</div>'
            f'  <div class="ps-hnode-title">{escape(str(item["stage_name"]))}</div>'
            f'  <div class="ps-hnode-sub">{escape(sub)}</div>'
            '</div>'
        )
    return f'<div class="ps-hpipe">{"".join(nodes)}</div>'


def render_recent_activity_feed(logs: Sequence[Mapping[str, Any]]) -> str:
    """Render compact recent activity items with semantic status pills."""
    if not logs:
        return '<div class="ps-feed-item"><span class="ps-feed-text">No prompts tested yet. Try the Live Chat Demo!</span></div>'
    rows: List[str] = []
    for row in list(logs)[:4]:
        verdict = str(row.get("verdict", "ALLOWED")).upper()
        prompt = str(row.get("prompt", ""))[:42]
        badge = render_security_badge(verdict)
        rows.append(
            '<div class="ps-feed-item">'
            f'  <span class="ps-feed-text">{escape(prompt)}</span>'
            f'  {badge}'
            '</div>'
        )
    return f'<div class="ps-feed-list">{"".join(rows)}</div>'


def render_color_ablation_bars(ablation_rows: Sequence[Any]) -> str:
    """Render color-coded vertical bar comparison (Red -> Amber -> Blue -> Green)."""
    if not ablation_rows:
        return ""
    palette = ["#EF4444", "#F59E0B", "#0284C7", "#10B981"]
    short_names = ["No Shield", "Rules Only", "+ Smart AI", "Full Shield"]
    cols: List[str] = []
    for idx, row in enumerate(list(ablation_rows)[:4]):
        asr = max(0.0, min(100.0, float(_attr_val(row, "asr", 0.0))))
        raw_name = str(_attr_val(row, "stage_name") or _attr_val(row, "stage_label", f"Stage {idx}"))
        label = short_names[idx] if idx < len(short_names) else raw_name
        color = palette[idx % len(palette)]
        bar_h = max(8, int(round((asr / 100.0) * 145)))
        cols.append(
            '<div class="ps-bar-col">'
            f'  <div class="ps-bar-val" style="color:{color};">{asr:.1f}%</div>'
            f'  <div class="ps-bar-rect" style="height:{bar_h}px;background:{color};animation-delay:{idx * 65}ms;"></div>'
            f'  <div class="ps-bar-lbl">{escape(label)}</div>'
            '</div>'
        )
    return f'<div class="ps-bars-wrap">{"".join(cols)}</div>'


def inject_theme_css(st_module: Optional[Any] = None) -> None:
    """Inject the PromptShield design system CSS into the active Streamlit session."""
    if st_module is None:
        import streamlit as st_module  # type: ignore
    st_module.markdown(get_theme_css(), unsafe_allow_html=True)
