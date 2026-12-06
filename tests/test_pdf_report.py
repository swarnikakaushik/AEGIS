"""Unit tests for AEGIS PDF Security Report generation."""

import unittest

from modules.pdf_report import generate_security_report_pdf


class TestPDFReport(unittest.TestCase):

    def test_generate_pdf_with_full_assessment_data(self):
        summary = {
            "overall_score": 78,
            "risk_exposure": 22,
            "risk_level": "LOW",
            "coverage_percent": 100,
            "assessed_count": 4,
            "total_categories": 4,
            "confirmed_observations_count": 2,
            "self_reported_count": 2,
            "explanation": "Composite safety score computed across 4 pillars.",
            "category_breakdowns": [
                {
                    "category": "App Permissions",
                    "score": 80,
                    "risk_level": "LOW",
                    "assessment_type": "SELF_REPORTED",
                    "status": "ASSESSED",
                    "findings": ["[JUSTIFIED] Location (MEDIUM) — GPS navigation"]
                },
                {
                    "category": "Account Security",
                    "score": 90,
                    "risk_level": "LOW",
                    "assessment_type": "SELF_REPORTED",
                    "status": "ASSESSED",
                    "findings": ["Secure practice: Unique passwords enabled."]
                },
                {
                    "category": "Browser Extensions",
                    "score": 72,
                    "risk_level": "MEDIUM",
                    "assessment_type": "CONFIRMED_OBSERVATION",
                    "status": "ASSESSED",
                    "findings": ["Broad Website Access: <all_urls>"]
                },
                {
                    "category": "Device / Windows Security",
                    "score": 70,
                    "risk_level": "MEDIUM",
                    "assessment_type": "CONFIRMED_OBSERVATION",
                    "status": "ASSESSED",
                    "findings": ["Device Encryption: Status UNKNOWN — Restricted"]
                }
            ]
        }
        recommendations = [
            {
                "category": "Browser Extensions",
                "priority": "HIGH",
                "action": "Restrict extension site access to On Click.",
                "finding": "Broad Website Access: <all_urls>"
            }
        ]
        unresolved = [
            {
                "severity": "MEDIUM",
                "category": "Device / Windows Security",
                "title": "Verify BitLocker encryption manually"
            }
        ]
        ml_metrics = {
            "accuracy": 0.95,
            "precision": 0.94,
            "recall": 0.96,
            "f1_score": 0.95,
            "test_samples": 60
        }

        pdf_bytes = generate_security_report_pdf(
            summary=summary,
            recommendations=recommendations,
            unresolved_findings=unresolved,
            ml_metrics=ml_metrics
        )
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 1500)

    def test_generate_pdf_unassessed_baseline_and_unicode(self):
        summary = {
            "overall_score": None,
            "risk_level": "UNASSESSED",
            "coverage_percent": 0,
            "assessed_count": 0,
            "total_categories": 4,
            "confirmed_observations_count": 0,
            "self_reported_count": 0,
            "explanation": "No pillars assessed yet — baseline report 🛡️.",
            "category_breakdowns": []
        }
        pdf_bytes = generate_security_report_pdf(summary=summary, recommendations=[])
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))


if __name__ == "__main__":
    unittest.main()
