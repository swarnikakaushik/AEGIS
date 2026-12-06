"""Unit tests for AEGIS Unified Risk Engine."""

import unittest
from modules.risk_engine import UnifiedRiskEngine, classify_risk


class TestUnifiedRiskEngine(unittest.TestCase):

    def setUp(self):
        self.engine = UnifiedRiskEngine()

    def test_classify_risk_tiers(self):
        self.assertEqual(classify_risk(100), "LOW")
        self.assertEqual(classify_risk(75), "LOW")
        self.assertEqual(classify_risk(74), "MEDIUM")
        self.assertEqual(classify_risk(50), "MEDIUM")
        self.assertEqual(classify_risk(49), "HIGH")
        self.assertEqual(classify_risk(0), "HIGH")
        self.assertEqual(classify_risk(None), "UNKNOWN")

    def test_empty_assessments(self):
        result = self.engine.calculate_overall_score({})
        self.assertIsNone(result["overall_score"])
        self.assertEqual(result["risk_level"], "UNASSESSED")
        self.assertEqual(result["coverage_percent"], 0)
        self.assertEqual(result["assessed_count"], 0)

    def test_all_categories_assessed(self):
        assessments = {
            "App Permissions": {"score": 80, "risk_level": "LOW", "assessment_type": "SELF_REPORTED"},
            "Account Security": {"score": 60, "risk_level": "MEDIUM", "assessment_type": "SELF_REPORTED"},
            "Browser Extensions": {"score": 90, "risk_level": "LOW", "assessment_type": "CONFIRMED_OBSERVATION"},
            "Device / Windows Security": {"score": 70, "risk_level": "MEDIUM", "assessment_type": "CONFIRMED_OBSERVATION"}
        }
        res = self.engine.calculate_overall_score(assessments)
        # Expected: 80*0.25 + 60*0.25 + 90*0.25 + 70*0.25 = 20 + 15 + 22.5 + 17.5 = 75
        self.assertEqual(res["overall_score"], 75)
        self.assertEqual(res["risk_level"], "LOW")
        self.assertEqual(res["coverage_percent"], 100)
        self.assertEqual(res["confirmed_observations_count"], 2)
        self.assertEqual(res["self_reported_count"], 2)

    def test_partial_assessments_weight_renormalization(self):
        assessments = {
            "App Permissions": {"score": 50, "risk_level": "MEDIUM", "assessment_type": "SELF_REPORTED"},
            "Account Security": {"score": 70, "risk_level": "MEDIUM", "assessment_type": "SELF_REPORTED"}
        }
        res = self.engine.calculate_overall_score(assessments)
        # 2 out of 4 = 50% coverage
        self.assertEqual(res["coverage_percent"], 50)
        self.assertEqual(res["assessed_count"], 2)
        # Re-normalized average: (50*0.25 + 70*0.25) / 0.50 = 60
        self.assertEqual(res["overall_score"], 60)
        self.assertEqual(res["risk_level"], "MEDIUM")

    def test_aggregate_recommendations_priority_sorting(self):
        assessments = {
            "Account Security": {
                "recommendations": ["Priority HIGH: Enable MFA immediately.", "Priority LOW: Review recovery phone."],
                "findings": ["MFA disabled", "Recovery phone not updated"]
            },
            "App Permissions": {
                "recommendations": ["Priority MEDIUM: Revoke location access."],
                "findings": ["Location anomaly"]
            }
        }
        recs = self.engine.aggregate_recommendations(assessments)
        self.assertEqual(len(recs), 3)
        self.assertEqual(recs[0]["priority"], "HIGH")
        self.assertEqual(recs[1]["priority"], "MEDIUM")
        self.assertEqual(recs[2]["priority"], "LOW")

    def test_aggregate_recommendations_handles_db_string_findings(self):
        assessments = {
            "Account Security": {
                "score": 55,
                "risk_level": "MEDIUM",
                "findings": "Secure practice: Unique passwords; HIGH RISK: Multi-Factor Authentication (MFA) is not enabled",
                "recommendations": "Priority HIGH: Enable MFA immediately using an authenticator app."
            }
        }
        recs = self.engine.aggregate_recommendations(assessments)
        self.assertEqual(len(recs), 1)
        # Must match the MFA finding string, not a single character 'S'
        self.assertIn("MFA", recs[0]["finding"])
        self.assertGreater(len(recs[0]["finding"]), 5)

    def test_deduplication_and_risk_distribution(self):
        assessments = {
            "Account Security": {
                "score": 60,
                "risk_level": "MEDIUM",
                "findings": ["MFA missing", "MFA missing"],
                "recommendations": ["Priority HIGH: Enable MFA.", "Priority HIGH: Enable MFA."]
            },
            "App Permissions": {"score": 85, "risk_level": "LOW"}
        }
        recs = self.engine.aggregate_recommendations(assessments)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["source_module"], "Account Security")

        summary = self.engine.calculate_overall_score(assessments)
        dist = self.engine.compute_risk_distribution(summary)
        self.assertEqual(dist["LOW"], 1)
        self.assertEqual(dist["MEDIUM"], 1)
        self.assertEqual(dist["UNASSESSED"], 2)


if __name__ == "__main__":
    unittest.main()
