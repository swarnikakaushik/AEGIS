"""Unit tests for AEGIS Windows Security Scanner."""

import unittest
from unittest.mock import patch

from modules.windows_scanner import (
    check_defender,
    check_encryption,
    check_firewall,
    check_screen_lock,
    check_updates,
    summarize_scan
)


class TestWindowsScanner(unittest.TestCase):

    def test_summarize_scan_zero_verified(self):
        # All checks unknown (e.g. sandbox or non-Windows environment)
        mock_results = {
            "Firewall": {"status": "UNKNOWN", "details": "Access restricted"},
            "Microsoft Defender": {"status": "UNKNOWN", "details": "Access restricted"},
            "Device Encryption": {"status": "UNKNOWN", "details": "Access restricted"},
            "Windows Updates": {"status": "UNKNOWN", "details": "Access restricted"},
            "Screen Lock": {"status": "UNKNOWN", "details": "Access restricted"}
        }
        summary = summarize_scan(mock_results)
        self.assertEqual(summary["total_checks"], 5)
        self.assertEqual(summary["verified_checks"], 0)
        self.assertEqual(summary["unknown"], 5)
        self.assertIsNone(summary["score"])
        self.assertEqual(summary["risk_level"], "UNKNOWN")

    def test_summarize_scan_fully_verified_secure(self):
        mock_results = {
            "Firewall": {"status": "SECURE", "details": "All profiles enabled"},
            "Microsoft Defender": {"status": "SECURE", "details": "Active"},
            "Device Encryption": {"status": "SECURE", "details": "BitLocker active"},
            "Windows Updates": {"status": "SECURE", "details": "Updated"},
            "Screen Lock": {"status": "SECURE", "details": "Timeout configured"}
        }
        summary = summarize_scan(mock_results)
        self.assertEqual(summary["secure"], 5)
        self.assertEqual(summary["warnings"], 0)
        self.assertEqual(summary["unknown"], 0)
        self.assertEqual(summary["confidence_percent"], 100)
        self.assertEqual(summary["score"], 100)
        self.assertEqual(summary["risk_level"], "LOW")

    def test_summarize_scan_with_warnings(self):
        mock_results = {
            "Firewall": {"status": "WARNING", "details": "Public disabled"},
            "Microsoft Defender": {"status": "SECURE", "details": "Active"},
            "Device Encryption": {"status": "WARNING", "details": "Unencrypted"},
            "Windows Updates": {"status": "SECURE", "details": "Updated"},
            "Screen Lock": {"status": "SECURE", "details": "Configured"}
        }
        summary = summarize_scan(mock_results)
        self.assertEqual(summary["secure"], 3)
        self.assertEqual(summary["warnings"], 2)
        self.assertEqual(summary["unknown"], 0)
        self.assertEqual(summary["score"], 60)
        self.assertEqual(summary["risk_level"], "MEDIUM")

    def test_summarize_scan_partial_unknown_non_deceptive(self):
        # 1 check SECURE, 4 checks UNKNOWN
        # Before our fix, (1 / 1) * 100 would give a misleading 100/100!
        # With our fix, confidence is 20%, score is calibrated with neutral baseline.
        mock_results = {
            "Firewall": {"status": "SECURE", "details": "Enabled"},
            "Microsoft Defender": {"status": "UNKNOWN", "details": "Restricted"},
            "Device Encryption": {"status": "UNKNOWN", "details": "Restricted"},
            "Windows Updates": {"status": "UNKNOWN", "details": "Restricted"},
            "Screen Lock": {"status": "UNKNOWN", "details": "Restricted"}
        }
        summary = summarize_scan(mock_results)
        self.assertEqual(summary["verified_checks"], 1)
        self.assertEqual(summary["confidence_percent"], 20)
        # Should not be 100
        self.assertLess(summary["score"], 80)

    @patch("modules.windows_scanner.run_powershell")
    def test_check_firewall_disabled_profiles(self, mock_ps):
        mock_ps.return_value = (
            '[{"Name": "Domain", "Enabled": true}, {"Name": "Public", "Enabled": false}]',
            None
        )
        res = check_firewall()
        self.assertEqual(res["status"], "WARNING")
        self.assertIn("Public", res["details"])

    @patch("modules.windows_scanner.run_powershell")
    def test_check_defender_disabled(self, mock_ps):
        mock_ps.return_value = (
            '{"AntivirusEnabled": false, "RealTimeProtectionEnabled": false}',
            None
        )
        res = check_defender()
        self.assertEqual(res["status"], "WARNING")
        self.assertIn("disabled", res["details"])

    @patch("modules.windows_scanner.run_powershell")
    def test_check_encryption_access_denied(self, mock_ps):
        mock_ps.return_value = (None, "Access is denied.")
        res = check_encryption()
        self.assertEqual(res["status"], "UNKNOWN")
        self.assertIn("BitLocker", res["details"])

    @patch("modules.windows_scanner.run_powershell")
    def test_check_screen_lock_secure(self, mock_ps):
        mock_ps.return_value = (
            '{"ScreenSaverActive": "1", "ScreenSaverIsSecure": "1", "ScreenSaveTimeOut": "600"}',
            None
        )
        res = check_screen_lock()
        self.assertEqual(res["status"], "SECURE")
        self.assertIn("10 min", res["details"])

    @patch("modules.windows_scanner.run_powershell")
    def test_check_updates_stale_hotfix_triggers_warning(self, mock_ps):
        mock_ps.return_value = (
            '{"Status": "OK", "HotFixID": "KB123456", "InstalledOn": "2020-01-15"}',
            None
        )
        res = check_updates()
        self.assertEqual(res["status"], "WARNING")
        self.assertIn("days old", res["details"])

    @patch("modules.windows_scanner.run_powershell")
    def test_check_defender_security_center_fallback(self, mock_ps):
        # ProductState 397568 (0x61100) has bit 0x1000 set -> active third-party AV
        mock_ps.return_value = (
            '{"FallbackAV": {"displayName": "ThirdParty AV", "productState": 397568}}',
            None
        )
        res = check_defender()
        self.assertEqual(res["status"], "SECURE")
        self.assertIn("ThirdParty AV", res["details"])


if __name__ == "__main__":
    unittest.main()
