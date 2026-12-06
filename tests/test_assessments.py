"""Unit tests for AEGIS Assessment Rules."""

import unittest
from modules.assessments import (
    assess_account_security,
    assess_device_security,
    assess_extensions,
    assess_permissions,
    calculate_score,
    evaluate_permission_purpose_alignment,
    get_risk_level
)


class TestAssessments(unittest.TestCase):

    def test_calculate_score_bounds(self):
        self.assertEqual(calculate_score(0), 100)
        self.assertEqual(calculate_score(100), 0)
        self.assertEqual(calculate_score(-20), 100)
        self.assertEqual(calculate_score(150), 0)
        self.assertEqual(calculate_score(35), 65)

    def test_get_risk_level(self):
        self.assertEqual(get_risk_level(85), "LOW")
        self.assertEqual(get_risk_level(75), "LOW")
        self.assertEqual(get_risk_level(74), "MEDIUM")
        self.assertEqual(get_risk_level(50), "MEDIUM")
        self.assertEqual(get_risk_level(49), "HIGH")
        self.assertEqual(get_risk_level(0), "HIGH")

    def test_permission_purpose_alignment(self):
        # Maps + Location should be functionally justified (points reduced)
        justified, text, points = evaluate_permission_purpose_alignment("Location", "GPS Navigation and Maps")
        self.assertTrue(justified)
        self.assertIn("Justified", text)
        self.assertLess(points, 20)

        # Flashlight + Location should be an anomaly (points increased)
        justified_anomaly, text_anomaly, points_anomaly = evaluate_permission_purpose_alignment("Location", "Flashlight Utility")
        self.assertFalse(justified_anomaly)
        self.assertIn("Anomaly", text_anomaly)
        self.assertGreater(points_anomaly, 20)

    def test_assess_permissions_no_permissions(self):
        res = assess_permissions([], "Utility")
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["risk_level"], "LOW")
        self.assertEqual(len(res["details"]), 0)

    def test_assess_permissions_anomalous_app(self):
        res = assess_permissions(["Location", "SMS", "Contacts"], "Flashlight")
        # All three are severe anomalies for a flashlight
        self.assertLess(res["score"], 50)
        self.assertEqual(res["risk_level"], "HIGH")
        self.assertTrue(any("ANOMALY" in f for f in res["findings"]))

    def test_account_security_flawed_vs_ideal(self):
        # Severe flaw: reused password, no MFA, no manager, no recovery
        bad = assess_account_security(
            reused_password=True,
            mfa_enabled=False,
            recovery_updated=False,
            password_manager=False
        )
        self.assertLessEqual(bad["score"], 20)
        self.assertEqual(bad["risk_level"], "HIGH")

        # Ideal posture
        good = assess_account_security(
            reused_password=False,
            mfa_enabled=True,
            recovery_updated=True,
            password_manager=True,
            uses_passphrases=True
        )
        self.assertEqual(good["score"], 100)
        self.assertEqual(good["risk_level"], "LOW")

    def test_device_security_checks(self):
        res_all_off = assess_device_security(False, False, False, False, False)
        self.assertEqual(res_all_off["score"], 0)
        self.assertEqual(res_all_off["risk_level"], "HIGH")

        res_all_on = assess_device_security(True, True, True, True, True)
        self.assertEqual(res_all_on["score"], 100)
        self.assertEqual(res_all_on["risk_level"], "LOW")

    def test_assess_extensions_unverified_source(self):
        res = assess_extensions(["Read and change all website data"], verified_source=False)
        self.assertLess(res["score"], 50)
        self.assertEqual(res["risk_level"], "HIGH")

    def test_missing_mfa_cannot_be_low_risk(self):
        res = assess_account_security(
            reused_password=False,
            mfa_enabled=False,
            recovery_updated=True,
            password_manager=True,
            uses_passphrases=True
        )
        self.assertLess(res["score"], 75)
        self.assertNotEqual(res["risk_level"], "LOW")

    def test_permission_contributions_sum_to_100_percent(self):
        res = assess_permissions(["Location", "Contacts", "Camera"], "Flashlight")
        total_pct = sum(d["contribution_percent"] for d in res["details"])
        self.assertAlmostEqual(total_pct, 100.0, delta=0.5)


if __name__ == "__main__":
    unittest.main()
