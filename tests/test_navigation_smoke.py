"""Smoke tests verifying all 10 Streamlit navigation sections and strict AEGIS branding."""

import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from modules import database


class TestNavigationSmoke(unittest.TestCase):

    def test_all_ten_navigation_sections_render(self):
        expected_sections = [
            "Overview",
            "PermissionGuard",
            "Account Security",
            "Extension Scanner",
            "Device Security",
            "Risk Intelligence",
            "Security History",
            "Reports",
            "AEGIS Assistant",
            "Settings"
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            temp_db = Path(tmpdir) / "smoke_aegis.db"
            with patch.object(database, "DB_PATH", temp_db):
                database.initialize_database()
                database.save_assessment(
                    category="Account Security",
                    score=80,
                    risk_level="LOW",
                    findings="Unique passwords active",
                    recommendations="Priority LOW: Keep MFA active",
                    assessment_type="SELF_REPORTED",
                    structured_findings=[
                        {
                            "severity": "MEDIUM",
                            "title": "Sample tracked finding",
                            "recommendation": "Review recovery options",
                            "is_issue": True
                        }
                    ]
                )

                app_path = str(Path(__file__).resolve().parent.parent / "app.py")
                at = AppTest.from_file(app_path, default_timeout=30)
                at.run()
                self.assertEqual(len(at.exception), 0, f"Initial load raised exception: {at.exception}")

                nav_radio = at.sidebar.radio[0]
                options = list(nav_radio.options)
                self.assertEqual(len(options), 10)
                for expected_name, actual_opt in zip(expected_sections, options):
                    self.assertIn(expected_name, actual_opt)

                for opt in options:
                    nav_radio.set_value(opt).run()
                    self.assertEqual(
                        len(at.exception),
                        0,
                        f"Section '{opt}' raised exception: {at.exception}"
                    )

    def test_strict_aegis_branding_no_version_two(self):
        root = Path(__file__).resolve().parent.parent
        files_to_check = [root / "app.py", root / "README.md"]
        files_to_check.extend((root / "modules").glob("*.py"))
        files_to_check.extend((root / "modules" / "pages").glob("*.py"))

        pattern = re.compile(r"AEGIS\s*2\.0|AEGIS\s*Version\s*2", re.IGNORECASE)
        for fpath in files_to_check:
            text = fpath.read_text(encoding="utf-8")
            self.assertIsNone(
                pattern.search(text),
                f"Prohibited versioned branding found in {fpath}"
            )


if __name__ == "__main__":
    unittest.main()
