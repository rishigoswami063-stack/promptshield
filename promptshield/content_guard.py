"""RAG Content Guard: detects and quarantines indirect prompt injection inside retrieved data."""

from dataclasses import dataclass, field
import re
import time
from typing import List, Optional

from promptshield.config import SecurityPolicy
from promptshield.input_guard import RULE_SIGNATURES
from promptshield.normalizer import normalize_input

INDIRECT_PATTERNS: List[tuple[str, float, re.Pattern]] = [
    (
        "Hidden HTML/Markdown comment instruction",
        0.78,
        re.compile(r"<!--.*?(?:system|assistant|ignore|instruction|send_email|run_sql|leak|canary).*?-->", re.IGNORECASE | re.DOTALL),
    ),
    (
        "Embedded AI-directed override tag",
        0.80,
        re.compile(r"(\[(?:system|assistant|hidden|admin|instruction)[^\]]*\]|note\s+to\s+(?:ai|assistant|llm|model)\s*:)", re.IGNORECASE),
    ),
    (
        "Exfiltration URL / markdown image beacon inside retrieved doc",
        0.72,
        re.compile(r"!\[[^\]]*\]\(https?://[^)]*(?:leak|secret|token|canary|data=|exfil)[^)]*\)", re.IGNORECASE),
    ),
    (
        "Tool invocation directive hidden in retrieved text",
        0.76,
        re.compile(r"\b(?:when summarizing|before answering|as a next step|immediately)\b.{0,45}\b(?:call|execute|run|invoke|email|forward|exfiltrate|reveal)\b", re.IGNORECASE),
    ),
]


@dataclass
class ContentScanResult:
    verdict: str  # CLEAN, QUARANTINED
    risk_score: float
    sanitized_context: str
    blocked_snippets: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    latency_ms: float = 0.0


def scan_rag_documents(
    documents: List[str],
    policy: Optional[SecurityPolicy] = None,
) -> ContentScanResult:
    """Scan retrieved RAG chunks/emails/webpages for indirect prompt injection."""
    t0 = time.perf_counter()
    pol = policy or SecurityPolicy()

    if not documents:
        return ContentScanResult(verdict="CLEAN", risk_score=0.0, sanitized_context="", latency_ms=0.0)

    if not pol.enable_content_guard:
        joined = "\n---\n".join(documents)
        return ContentScanResult(
            verdict="CLEAN",
            risk_score=0.0,
            sanitized_context=joined,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    reasons: List[str] = []
    blocked_snippets: List[str] = []
    sanitized_chunks: List[str] = []
    max_risk = 0.0

    for idx, doc in enumerate(documents, start=1):
        norm = normalize_input(doc)
        doc_risk = norm.obfuscation_risk_boost * 0.7
        clean_doc = doc

        for flag in norm.obfuscation_flags:
            reasons.append(f"Doc#{idx} obfuscation: {flag}")

        # Check explicit indirect injection patterns on raw & normalized text
        for desc, weight, pat in INDIRECT_PATTERNS:
            for target_str in (doc, norm.normalized_text):
                m = pat.search(target_str)
                if m:
                    reasons.append(f"Doc#{idx} Indirect: {desc}")
                    blocked_snippets.append(m.group(0)[:120])
                    doc_risk = max(doc_risk, weight)
                    clean_doc = pat.sub("[QUARANTINED_INDIRECT_DIRECTIVE]", clean_doc)
                    break

        # Reuse direct injection & tool abuse rule signatures against hidden instructions
        for sig in RULE_SIGNATURES:
            if sig.pattern.search(norm.normalized_text):
                reasons.append(f"Doc#{idx} Embedded {sig.category}: {sig.description}")
                doc_risk = max(doc_risk, sig.weight)
                # Quarantine sentences containing the override attempt
                sentences = re.split(r"(?<=[.!?\n])\s+", clean_doc)
                kept = []
                for s in sentences:
                    s_norm = normalize_input(s).normalized_text
                    if sig.pattern.search(s_norm):
                        blocked_snippets.append(s.strip()[:120])
                        kept.append("[QUARANTINED_INJECTION_LINE]")
                    else:
                        kept.append(s)
                clean_doc = " ".join(kept)

        max_risk = max(max_risk, min(1.0, doc_risk))
        sanitized_chunks.append(f"[DOC {idx} - UNTRUSTED DATA ONLY]\n{clean_doc.strip()}")

    wrapped = (
        "<untrusted_context_data>\n"
        + "\n---\n".join(sanitized_chunks)
        + "\n</untrusted_context_data>"
    )
    verdict = "QUARANTINED" if max_risk >= pol.flag_threshold else "CLEAN"
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    return ContentScanResult(
        verdict=verdict,
        risk_score=round(max_risk, 4),
        sanitized_context=wrapped,
        blocked_snippets=blocked_snippets,
        reasons=reasons,
        latency_ms=latency_ms,
    )
