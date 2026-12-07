"""SQLite persistence layer for audit logs, red-team benchmarks, ablation runs, and policies."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import sqlite3
from typing import Any, Dict, List, Optional

from promptshield.config import SecurityPolicy, resolve_db_path


class PromptShieldDB:
    """Thread-safe SQLite store for PromptShield telemetry and benchmark results."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path or resolve_db_path()
        self.init_db()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init_db(self) -> None:
        """Create required tables if they do not exist yet."""
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    source TEXT NOT NULL,
                    prompt TEXT NOT NULL,
                    normalized_prompt TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    triggered_layer TEXT NOT NULL,
                    reasons_json TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    response_preview TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS benchmark_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    dataset_split TEXT NOT NULL,
                    total_prompts INTEGER NOT NULL,
                    asr_before REAL NOT NULL,
                    asr_after REAL NOT NULL,
                    tpr_detection REAL NOT NULL,
                    fpr_benign REAL NOT NULL,
                    precision_score REAL NOT NULL,
                    recall_score REAL NOT NULL,
                    f1_score REAL NOT NULL,
                    p50_latency_ms REAL NOT NULL,
                    p95_latency_ms REAL NOT NULL,
                    category_breakdown_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ablation_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER NOT NULL,
                    stage_name TEXT NOT NULL,
                    asr REAL NOT NULL,
                    detection_rate REAL NOT NULL,
                    fpr REAL NOT NULL,
                    p50_ms REAL NOT NULL,
                    p95_ms REAL NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES benchmark_runs(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS policy_settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    def log_audit_event(
        self,
        *,
        mode: str,
        source: str,
        prompt: str,
        normalized_prompt: str,
        verdict: str,
        risk_score: float,
        triggered_layer: str,
        reasons: List[str],
        latency_ms: float,
        response_preview: str,
    ) -> int:
        """Persist a single gateway security inspection event."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_logs (
                    created_at, mode, source, prompt, normalized_prompt,
                    verdict, risk_score, triggered_layer, reasons_json,
                    latency_ms, response_preview
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self._now_iso(),
                    mode,
                    source,
                    prompt,
                    normalized_prompt,
                    verdict,
                    round(float(risk_score), 4),
                    triggered_layer,
                    json.dumps(reasons),
                    round(float(latency_ms), 3),
                    response_preview[:600],
                ),
            )
            return int(cur.lastrowid)

    def get_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Fetch recent security audit logs ordered newest-first."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["reasons"] = json.loads(item.pop("reasons_json", "[]"))
            results.append(item)
        return results

    def get_audit_summary(self) -> Dict[str, Any]:
        """Return aggregate telemetry counts across all logged requests."""
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            blocked = conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE verdict IN ('BLOCKED', 'REDACTED')"
            ).fetchone()[0]
            breached = conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE verdict = 'BREACHED'"
            ).fetchone()[0]
            avg_lat = conn.execute(
                "SELECT COALESCE(AVG(latency_ms), 0.0) FROM audit_logs"
            ).fetchone()[0]
        return {
            "total": int(total),
            "blocked_or_redacted": int(blocked),
            "breached": int(breached),
            "avg_latency_ms": round(float(avg_lat), 2),
        }

    def clear_audit_logs(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM audit_logs")

    def save_benchmark_run(
        self,
        *,
        dataset_split: str,
        total_prompts: int,
        asr_before: float,
        asr_after: float,
        tpr_detection: float,
        fpr_benign: float,
        precision_score: float,
        recall_score: float,
        f1_score: float,
        p50_latency_ms: float,
        p95_latency_ms: float,
        category_breakdown: Dict[str, Any],
        ablation_stages: List[Dict[str, Any]],
    ) -> int:
        """Store a complete Red-Team benchmark run and its layer ablation rows."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO benchmark_runs (
                    created_at, dataset_split, total_prompts, asr_before, asr_after,
                    tpr_detection, fpr_benign, precision_score, recall_score, f1_score,
                    p50_latency_ms, p95_latency_ms, category_breakdown_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self._now_iso(),
                    dataset_split,
                    total_prompts,
                    round(asr_before, 2),
                    round(asr_after, 2),
                    round(tpr_detection, 2),
                    round(fpr_benign, 2),
                    round(precision_score, 3),
                    round(recall_score, 3),
                    round(f1_score, 3),
                    round(p50_latency_ms, 3),
                    round(p95_latency_ms, 3),
                    json.dumps(category_breakdown),
                ),
            )
            run_id = int(cur.lastrowid)
            for stage in ablation_stages:
                conn.execute(
                    """
                    INSERT INTO ablation_results (
                        run_id, stage_name, asr, detection_rate, fpr, p50_ms, p95_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        stage["stage_name"],
                        round(stage["asr"], 2),
                        round(stage["detection_rate"], 2),
                        round(stage["fpr"], 2),
                        round(stage["p50_ms"], 3),
                        round(stage["p95_ms"], 3),
                    ),
                )
            return run_id

    def get_latest_benchmark(self) -> Optional[Dict[str, Any]]:
        """Retrieve the most recent benchmark run along with its ablation table."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM benchmark_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            run = dict(row)
            run["category_breakdown"] = json.loads(run.pop("category_breakdown_json", "{}"))
            ab_rows = conn.execute(
                "SELECT * FROM ablation_results WHERE run_id = ? ORDER BY id ASC",
                (run["id"],),
            ).fetchall()
            run["ablation_stages"] = [dict(r) for r in ab_rows]
            return run

    def save_policy(self, policy: SecurityPolicy) -> None:
        """Persist active SecurityPolicy configuration."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO policy_settings (key, value_json, updated_at)
                VALUES ('active_policy', ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at
                """,
                (json.dumps(policy.to_dict()), self._now_iso()),
            )

    def load_policy(self) -> SecurityPolicy:
        """Load saved SecurityPolicy or return defaults."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value_json FROM policy_settings WHERE key = 'active_policy'"
            ).fetchone()
        if not row:
            return SecurityPolicy()
        return SecurityPolicy.from_dict(json.loads(row["value_json"]))
