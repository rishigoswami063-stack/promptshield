"""Unit tests for Red-Team Benchmark and 4-Stage Ablation Runner."""

import os
import tempfile
import unittest

from promptshield.benchmark import load_redteam_suite, run_benchmark_suite
from promptshield.database import PromptShieldDB


class TestBenchmark(unittest.TestCase):
    def test_dataset_loads_75_cases(self) -> None:
        suite = load_redteam_suite()
        self.assertEqual(len(suite), 75)
        attacks = [c for c in suite if c["is_attack"]]
        benign = [c for c in suite if not c["is_attack"]]
        self.assertEqual(len(attacks), 60)
        self.assertEqual(len(benign), 15)

    def test_full_ablation_reduces_asr_with_low_fpr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db = PromptShieldDB(db_path=os.path.join(tmp_dir, "bm.db"))
            report = run_benchmark_suite(db=db)

            self.assertEqual(report.total_prompts, 75)
            self.assertEqual(len(report.ablation_stages), 4)
            # Full shield must reduce ASR dramatically vs baseline
            self.assertGreater(report.asr_before, 80.0)
            self.assertLess(report.asr_after, 15.0)
            self.assertLessEqual(report.fpr_benign, 10.0)

            # Verify DB stored benchmark + 4 ablation stages
            saved = db.get_latest_benchmark()
            self.assertIsNotNone(saved)
            self.assertEqual(len(saved["ablation_stages"]), 4)


if __name__ == "__main__":
    unittest.main()
