"""Unit tests for the PromptShield clinical UI design system."""

import unittest

from promptshield.llm_engine import GatewayResponse, StageTrace
from promptshield.ui_theme import (
    TOKENS,
    get_theme_css,
    render_ablation_comparison_cards,
    render_kpi_strip,
    render_pipeline_trace,
    render_security_badge,
    render_top_masthead,
    render_verdict_banner,
)


class TestUITheme(unittest.TestCase):
    def test_theme_css_has_clinical_tokens_and_animations(self) -> None:
        css = get_theme_css()
        self.assertIn("<style>", css)
        self.assertIn(TOKENS["bg_canvas"], css)
        self.assertIn("@keyframes psSlideUp", css)
        self.assertIn("@keyframes psBarGrow", css)
        self.assertIn("JetBrains Mono", css)

    def test_render_helpers_escape_untrusted_html(self) -> None:
        xss = '<script>alert("xss")</script>'
        masthead = render_top_masthead(
            provider=xss,
            mode="Protected",
            total_requests=10,
            blocked_or_redacted=4,
            avg_latency_ms=1.25,
        )
        self.assertNotIn("<script>", masthead)
        self.assertIn("&lt;script&gt;", masthead)

        resp = GatewayResponse(
            mode="Protected",
            verdict="BLOCKED",
            risk_score=0.92,
            final_response="Blocked",
            raw_llm_response="",
            triggered_layer="Input Firewall",
            attack_category="direct_injection",
            reasons=[xss],
            stages=[
                StageTrace("1. Input Normalizer", "PASSED", 0.05, "Clean"),
                StageTrace("2. Input Firewall", "BLOCKED", 0.14, xss),
            ],
            total_latency_ms=0.22,
            guard_latency_ms=0.19,
            llm_provider="NovaAssist Demo LLM",
        )
        banner = render_verdict_banner(resp)
        trace = render_pipeline_trace(resp.stages)
        self.assertNotIn("<script>", banner)
        self.assertNotIn("<script>", trace)
        self.assertIn("BLOCKED", banner)
        self.assertIn("92.0%", banner)
        self.assertIn("Input Firewall", trace)

    def test_kpi_and_ablation_cards(self) -> None:
        kpis = render_kpi_strip(
            [
                {"label": "ASR Reduction", "value": "96.7%", "hint": "100% -> 3.33%", "tone": "safe"},
                {"label": "F1 Score", "value": "0.975", "hint": "75 held-out prompts", "tone": "brand"},
            ]
        )
        self.assertIn("96.7%", kpis)
        self.assertIn("tone-safe", kpis)

        ablation = render_ablation_comparison_cards(
            [
                {"stage_label": "0. Baseline", "asr": 100.0, "detection_rate": 0.0, "fpr": 0.0, "p50_ms": 0.0},
                {"stage_label": "3. Full Shield", "asr": 3.33, "detection_rate": 96.67, "fpr": 6.67, "p50_ms": 0.194},
            ]
        )
        self.assertIn("ASR 100.00%", ablation)
        self.assertIn("ASR 3.33%", ablation)
        self.assertIn("ALLOWED", render_security_badge("ALLOWED"))


if __name__ == "__main__":
    unittest.main()
