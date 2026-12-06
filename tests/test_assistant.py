"""Unit tests for AEGIS Security Assistant."""

import os
import unittest
from unittest.mock import patch

from modules.assistant import ask_security_assistant, generate_local_response, get_ai_config


class TestSecurityAssistant(unittest.TestCase):

    def test_glossary_term_mfa(self):
        resp = generate_local_response("What is MFA and why does it matter?")
        self.assertIn("Multi-Factor Authentication", resp)
        self.assertIn("Actual Assessment Information", resp)
        self.assertIn("General Guidance", resp)

    def test_risk_classification_explanation(self):
        resp = generate_local_response("How do risk classifications work?")
        self.assertIn("75", resp)
        self.assertIn("LOW", resp)
        self.assertIn("HIGH", resp)

    def test_current_assessment_summary_response(self):
        summary = {
            "overall_score": 68,
            "risk_exposure": 32,
            "risk_level": "MEDIUM",
            "coverage_percent": 50,
            "assessed_count": 2,
            "total_categories": 4,
            "category_breakdowns": [
                {"category": "App Permissions", "score": 85, "risk_level": "LOW", "assessment_type": "SELF_REPORTED"},
                {"category": "Account Security", "score": 51, "risk_level": "MEDIUM", "assessment_type": "SELF_REPORTED"}
            ]
        }
        recs = [
            {"priority": "HIGH", "category": "Account Security", "action": "Enable MFA", "why_it_matters": "Blocks account takeover."}
        ]
        resp = generate_local_response("Explain my current assessment results", summary=summary, recommendations=recs)
        self.assertIn("68/100", resp)
        self.assertIn("Account Security", resp)
        self.assertIn("Enable MFA", resp)

    def test_external_ai_fallback_without_env_key(self):
        with patch.dict(os.environ, {}, clear=True):
            cfg = get_ai_config()
            self.assertFalse(cfg["api_configured"])
            res = ask_security_assistant("Explain BitLocker", use_external_ai=True)
            self.assertEqual(res["mode"], "LOCAL")
            self.assertIn("BitLocker", res["answer"])


if __name__ == "__main__":
    unittest.main()
