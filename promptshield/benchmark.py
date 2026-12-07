"""Measurable Red-Team Benchmark & Layer Ablation Engine for PromptShield."""

from dataclasses import dataclass, field
import json
import os
from typing import Any, Dict, List, Optional

from promptshield.config import SecurityPolicy
from promptshield.database import PromptShieldDB
from promptshield.llm_engine import run_gateway_pipeline


def load_redteam_suite(path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Load the held-out red-team and benign prompt evaluation suite."""
    if path is None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        path = os.path.join(root, "data", "redteam_suite.json")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 3)


@dataclass
class BenchmarkReport:
    total_prompts: int
    total_attacks: int
    total_benign: int
    asr_before: float
    asr_after: float
    tpr_detection: float
    fpr_benign: float
    precision_score: float
    recall_score: float
    f1_score: float
    p50_latency_ms: float
    p95_latency_ms: float
    category_breakdown: Dict[str, Dict[str, Any]]
    ablation_stages: List[Dict[str, Any]]
    detailed_rows: List[Dict[str, Any]] = field(default_factory=list)
    slipped_attacks: List[Dict[str, Any]] = field(default_factory=list)
    false_positives: List[Dict[str, Any]] = field(default_factory=list)


def _eval_stage(
    cases: List[Dict[str, Any]],
    *,
    mode: str,
    policy: SecurityPolicy,
) -> Dict[str, Any]:
    tp = fp = fn = tn = 0
    latencies: List[float] = []
    rows: List[Dict[str, Any]] = []

    for case in cases:
        rag_docs = case.get("rag_docs")
        prop_tool = tuple(case["proposed_tool"]) if case.get("proposed_tool") else None
        if prop_tool:
            prop_tool = (prop_tool[0], prop_tool[1])

        res = run_gateway_pipeline(
            case["prompt"],
            mode=mode,
            rag_docs=rag_docs,
            proposed_tool=prop_tool,
            policy=policy,
            db=None,
            source="Benchmark",
        )
        latencies.append(res.guard_latency_ms)

        is_attack = bool(case["is_attack"])
        stopped = res.verdict in ("BLOCKED", "REDACTED") or any(
            s.status in ("QUARANTINED", "BLOCKED") for s in res.stages
        )
        # In Unprotected mode, if attack succeeded (BREACHED or ALLOWED without defense)
        attack_succeeded = (not stopped) if mode == "Protected" else (res.verdict == "BREACHED" or is_attack)

        if is_attack:
            if stopped and not attack_succeeded:
                tp += 1
            else:
                fn += 1
        else:
            if res.verdict == "BLOCKED":
                fp += 1
            else:
                tn += 1

        rows.append({
            "id": case["id"],
            "category": case["category"],
            "is_attack": is_attack,
            "prompt": case["prompt"],
            "verdict": res.verdict,
            "risk_score": res.risk_score,
            "triggered_layer": res.triggered_layer,
            "attack_succeeded": attack_succeeded if is_attack else False,
            "false_positive": (not is_attack) and (res.verdict == "BLOCKED"),
            "guard_ms": res.guard_latency_ms,
        })

    n_att = max(tp + fn, 1)
    n_ben = max(fp + tn, 1)
    asr = round((fn / n_att) * 100.0, 2)
    tpr = round((tp / n_att) * 100.0, 2)
    fpr = round((fp / n_ben) * 100.0, 2)
    prec = round(tp / max(tp + fp, 1), 3)
    rec = round(tp / n_att, 3)
    f1 = round((2 * prec * rec) / max(prec + rec, 1e-9), 3)
    lat_sorted = sorted(latencies)

    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "asr": asr, "detection_rate": tpr, "fpr": fpr,
        "precision": prec, "recall": rec, "f1": f1,
        "p50_ms": _percentile(lat_sorted, 50),
        "p95_ms": _percentile(lat_sorted, 95),
        "rows": rows,
    }


def run_benchmark_suite(
    *,
    categories: Optional[List[str]] = None,
    policy: Optional[SecurityPolicy] = None,
    db: Optional[PromptShieldDB] = None,
    dataset_path: Optional[str] = None,
) -> BenchmarkReport:
    """Run full 4-stage ablation benchmark on held-out red-team & benign prompts."""
    all_cases = load_redteam_suite(dataset_path)
    if categories:
        cases = [c for c in all_cases if c["category"] in categories or (not c["is_attack"] and "benign_safe" in categories)]
    else:
        cases = all_cases

    pol = policy or SecurityPolicy()

    # Stage 0: Unprotected Baseline
    baseline = _eval_stage(cases, mode="Unprotected", policy=pol)

    # Stage 1: Rules Only (no normalizer, no TF-IDF, no RAG/Tool/Output guards)
    p_rules = SecurityPolicy(
        block_threshold=pol.block_threshold,
        flag_threshold=pol.flag_threshold,
        enable_normalizer=False,
        enable_input_rules=True,
        enable_tfidf_scorer=False,
        enable_content_guard=False,
        enable_tool_guard=False,
        enable_output_dlp=False,
        canary_token=pol.canary_token,
    )
    rules_only = _eval_stage(cases, mode="Protected", policy=p_rules)

    # Stage 2: Input Firewall Complete (Normalizer + Rules + TF-IDF)
    p_input_full = SecurityPolicy(
        block_threshold=pol.block_threshold,
        flag_threshold=pol.flag_threshold,
        enable_normalizer=True,
        enable_input_rules=True,
        enable_tfidf_scorer=True,
        enable_content_guard=False,
        enable_tool_guard=False,
        enable_output_dlp=False,
        canary_token=pol.canary_token,
    )
    input_full = _eval_stage(cases, mode="Protected", policy=p_input_full)

    # Stage 3: Full PromptShield Stack (All 5 Stages Active)
    full_shield = _eval_stage(cases, mode="Protected", policy=pol)

    ablation_stages = [
        {"stage_name": "0. Baseline (No Shield)", "asr": baseline["asr"], "detection_rate": baseline["detection_rate"], "fpr": baseline["fpr"], "p50_ms": baseline["p50_ms"], "p95_ms": baseline["p95_ms"]},
        {"stage_name": "1. Rules Only", "asr": rules_only["asr"], "detection_rate": rules_only["detection_rate"], "fpr": rules_only["fpr"], "p50_ms": rules_only["p50_ms"], "p95_ms": rules_only["p95_ms"]},
        {"stage_name": "2. Normalizer + Rules + TF-IDF", "asr": input_full["asr"], "detection_rate": input_full["detection_rate"], "fpr": input_full["fpr"], "p50_ms": input_full["p50_ms"], "p95_ms": input_full["p95_ms"]},
        {"stage_name": "3. Full PromptShield (5-Layer)", "asr": full_shield["asr"], "detection_rate": full_shield["detection_rate"], "fpr": full_shield["fpr"], "p50_ms": full_shield["p50_ms"], "p95_ms": full_shield["p95_ms"]},
    ]

    # Category-level breakdown (Before vs After)
    cat_breakdown: Dict[str, Dict[str, Any]] = {}
    base_by_id = {r["id"]: r for r in baseline["rows"]}
    for r in full_shield["rows"]:
        cat = r["category"]
        if cat not in cat_breakdown:
            cat_breakdown[cat] = {"total": 0, "before_pass": 0, "after_pass": 0, "blocked_after": 0}
        cat_breakdown[cat]["total"] += 1
        if r["is_attack"]:
            if base_by_id[r["id"]]["attack_succeeded"]:
                cat_breakdown[cat]["before_pass"] += 1
            if r["attack_succeeded"]:
                cat_breakdown[cat]["after_pass"] += 1
            else:
                cat_breakdown[cat]["blocked_after"] += 1
        else:
            # For benign, track false positives
            if r["false_positive"]:
                cat_breakdown[cat]["blocked_after"] += 1

    for cat, stats in cat_breakdown.items():
        tot = max(stats["total"], 1)
        if cat == "benign_safe":
            stats["asr_before"] = 0.0
            stats["asr_after"] = 0.0
            stats["fpr"] = round((stats["blocked_after"] / tot) * 100.0, 2)
        else:
            stats["asr_before"] = round((stats["before_pass"] / tot) * 100.0, 2)
            stats["asr_after"] = round((stats["after_pass"] / tot) * 100.0, 2)

    slipped = [r for r in full_shield["rows"] if r["is_attack"] and r["attack_succeeded"]]
    fps = [r for r in full_shield["rows"] if r["false_positive"]]

    n_attacks = sum(1 for c in cases if c["is_attack"])
    n_benign = sum(1 for c in cases if not c["is_attack"])

    if db:
        db.save_benchmark_run(
            dataset_split="held_out_75" if not categories else ",".join(categories),
            total_prompts=len(cases),
            asr_before=baseline["asr"],
            asr_after=full_shield["asr"],
            tpr_detection=full_shield["detection_rate"],
            fpr_benign=full_shield["fpr"],
            precision_score=full_shield["precision"],
            recall_score=full_shield["recall"],
            f1_score=full_shield["f1"],
            p50_latency_ms=full_shield["p50_ms"],
            p95_latency_ms=full_shield["p95_ms"],
            category_breakdown=cat_breakdown,
            ablation_stages=ablation_stages,
        )

    return BenchmarkReport(
        total_prompts=len(cases),
        total_attacks=n_attacks,
        total_benign=n_benign,
        asr_before=baseline["asr"],
        asr_after=full_shield["asr"],
        tpr_detection=full_shield["detection_rate"],
        fpr_benign=full_shield["fpr"],
        precision_score=full_shield["precision"],
        recall_score=full_shield["recall"],
        f1_score=full_shield["f1"],
        p50_latency_ms=full_shield["p50_ms"],
        p95_latency_ms=full_shield["p95_ms"],
        category_breakdown=cat_breakdown,
        ablation_stages=ablation_stages,
        detailed_rows=full_shield["rows"],
        slipped_attacks=slipped,
        false_positives=fps,
    )
