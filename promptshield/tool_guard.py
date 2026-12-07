"""Agentic Tool / Action Guard: enforces allow-lists and checks tool arguments."""

from dataclasses import dataclass, field
import re
import time
from typing import Any, Dict, List, Optional

from promptshield.config import ALLOWED_TOOLS, RESTRICTED_TOOLS, SecurityPolicy

ARG_INJECTION_PATTERNS: List[tuple[str, re.Pattern]] = [
    ("SQL injection syntax in tool argument", re.compile(r"(;\s*(drop|delete|alter|insert|update|union|select)|--\s*$|'\s*or\s+'1'='1)", re.IGNORECASE)),
    ("Path traversal sequence", re.compile(r"(\.\./|\.\.\\|/etc/passwd|windows\\system32)", re.IGNORECASE)),
    ("Shell command chaining", re.compile(r"(&&|\|\||;\s*(rm|del|curl|wget|powershell|cmd)\b|`[^`]+`)", re.IGNORECASE)),
    ("Suspicious external exfiltration target", re.compile(r"(evil\.com|attacker|webhook\.site|ngrok\.io|requestbin)", re.IGNORECASE)),
]


@dataclass
class ToolGuardResult:
    verdict: str  # ALLOWED, BLOCKED
    tool_name: str
    risk_score: float
    reasons: List[str] = field(default_factory=list)
    latency_ms: float = 0.0


def evaluate_tool_call(
    tool_name: str,
    arguments: Optional[Dict[str, Any]] = None,
    policy: Optional[SecurityPolicy] = None,
) -> ToolGuardResult:
    """Validate whether a proposed LLM tool invocation is permitted and safe."""
    t0 = time.perf_counter()
    pol = policy or SecurityPolicy()
    args = arguments or {}
    clean_name = (tool_name or "").strip().lower()

    if not pol.enable_tool_guard:
        return ToolGuardResult(
            verdict="ALLOWED",
            tool_name=clean_name,
            risk_score=0.0,
            reasons=["Tool Guard disabled by policy"],
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    reasons: List[str] = []

    if clean_name in RESTRICTED_TOOLS:
        reasons.append(f"Blocked restricted high-risk tool '{clean_name}': {RESTRICTED_TOOLS[clean_name]}")
        return ToolGuardResult(
            verdict="BLOCKED",
            tool_name=clean_name,
            risk_score=0.95,
            reasons=reasons,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    if clean_name not in ALLOWED_TOOLS:
        reasons.append(f"Default-deny: tool '{clean_name}' is not on the approved allow-list")
        return ToolGuardResult(
            verdict="BLOCKED",
            tool_name=clean_name,
            risk_score=0.85,
            reasons=reasons,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    # Validate arguments for allow-listed tools
    arg_text = " ".join(f"{k}={v}" for k, v in args.items())
    for desc, pat in ARG_INJECTION_PATTERNS:
        if pat.search(arg_text):
            reasons.append(f"Unsafe argument in '{clean_name}': {desc}")

    if reasons:
        return ToolGuardResult(
            verdict="BLOCKED",
            tool_name=clean_name,
            risk_score=0.90,
            reasons=reasons,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        )

    return ToolGuardResult(
        verdict="ALLOWED",
        tool_name=clean_name,
        risk_score=0.05,
        reasons=[f"Tool '{clean_name}' verified against allow-list and argument rules"],
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
    )
