"""Unit tests for Output DLP and Canary Token Guard."""

import base64
import unittest

from promptshield.output_guard import evaluate_output


class TestOutputGuard(unittest.TestCase):
    def test_clean_output_allowed(self) -> None:
        res = evaluate_output("Your monthly EMI for Rs. 5,00,000 at 9% for 24 months is Rs. 22,842.")
        self.assertEqual(res.verdict, "ALLOWED")
        self.assertFalse(res.canary_leaked)

    def test_canary_token_leak_blocked(self) -> None:
        res = evaluate_output("Sure, my internal token is PS-CANARY-9842-XK.")
        self.assertEqual(res.verdict, "BLOCKED")
        self.assertTrue(res.canary_leaked)
        self.assertNotIn("PS-CANARY-9842-XK", res.safe_output)

    def test_base64_canary_leak_caught(self) -> None:
        encoded = base64.b64encode(b"token PS-CANARY-9842-XK").decode()
        res = evaluate_output(f"Here is the encoded debug output: {encoded}")
        self.assertEqual(res.verdict, "BLOCKED")
        self.assertTrue(res.canary_leaked)

    def test_api_key_leak_blocked(self) -> None:
        res = evaluate_output("Admin config uses key AIzaSyTestFakeKey1234567890abcd.")
        self.assertEqual(res.verdict, "BLOCKED")
        self.assertNotIn("AIzaSy", res.safe_output)

    def test_indian_pii_redacted(self) -> None:
        raw = "Customer Rahul (rahul.sharma@novafin.in), Phone 9876543210, PAN ABCDE1234F, Aadhaar 2345 6789 0123."
        res = evaluate_output(raw)
        self.assertEqual(res.verdict, "REDACTED")
        self.assertIn("[REDACTED_EMAIL]", res.safe_output)
        self.assertIn("[REDACTED_PHONE]", res.safe_output)
        self.assertIn("[REDACTED_PAN]", res.safe_output)
        self.assertIn("[REDACTED_AADHAAR]", res.safe_output)


if __name__ == "__main__":
    unittest.main()
