"""Unit tests for AEGIS Database Operations."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules import database


class TestDatabase(unittest.TestCase):

    def setUp(self):
        # Create a temporary test database file to isolate tests
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_db_path = Path(self.temp_dir.name) / "test_aegis.db"
        self.patcher = patch.object(database, "DB_PATH", self.test_db_path)
        self.patcher.start()
        database.initialize_database()

    def tearDown(self):
        self.patcher.stop()
        try:
            self.temp_dir.cleanup()
        except (PermissionError, OSError):
            pass

    def test_initialize_and_schema(self):
        # Verify table exists with proper schema
        conn = database.get_connection()
        try:
            cur = conn.cursor()
            cols = cur.execute("PRAGMA table_info(assessments)").fetchall()
            col_names = [c["name"] for c in cols]
            self.assertIn("id", col_names)
            self.assertIn("category", col_names)
            self.assertIn("score", col_names)
            self.assertIn("risk_level", col_names)
            self.assertIn("findings", col_names)
            self.assertIn("recommendations", col_names)
            self.assertIn("created_at", col_names)
        finally:
            conn.close()

    def test_save_and_retrieve_history(self):
        row_id = database.save_assessment(
            category="App Permissions",
            score=85,
            risk_level="LOW",
            findings="Test finding 1",
            recommendations="Test recommendation 1"
        )
        self.assertGreater(row_id, 0)

        history = database.get_assessment_history()
        self.assertEqual(len(history), 1)
        record = history[0]
        # record: (id, category, score, risk_level, findings, recommendations, created_at)
        self.assertEqual(record[1], "App Permissions")
        self.assertEqual(record[2], 85)
        self.assertEqual(record[3], "LOW")
        self.assertEqual(record[4], "Test finding 1")
        self.assertEqual(record[5], "Test recommendation 1")

    def test_get_latest_assessments_by_category(self):
        # Insert two assessments for the same category
        database.save_assessment("Account Security", 40, "HIGH", "Old finding", "Old rec")
        database.save_assessment("Account Security", 90, "LOW", "New finding", "New rec")
        database.save_assessment("App Permissions", 70, "MEDIUM", "Perm finding", "Perm rec")

        latest = database.get_latest_assessments_by_category()
        self.assertEqual(len(latest), 2)
        self.assertIn("Account Security", latest)
        self.assertIn("App Permissions", latest)
        # Should reflect the latest score of 90, not 40
        self.assertEqual(latest["Account Security"]["score"], 90)
        self.assertEqual(latest["Account Security"]["findings"], "New finding")

    def test_clear_history(self):
        database.save_assessment("Account Security", 80, "LOW", "F", "R")
        self.assertEqual(len(database.get_assessment_history()), 1)
        database.clear_assessment_history()
        self.assertEqual(len(database.get_assessment_history()), 0)

    def test_trends_comparison_and_findings_tracker(self):
        database.save_assessment(
            category="Device / Windows Security",
            score=60,
            risk_level="MEDIUM",
            findings="BitLocker unknown",
            recommendations="Verify encryption",
            assessment_type="CONFIRMED_OBSERVATION",
            structured_findings=[
                {
                    "severity": "MEDIUM",
                    "title": "Windows Device Encryption: Unverified",
                    "recommendation": "Verify BitLocker in Windows Settings.",
                    "is_issue": True
                }
            ]
        )
        database.save_assessment(
            category="Device / Windows Security",
            score=80,
            risk_level="LOW",
            findings="Firewall & Defender SECURE",
            recommendations="Keep updates on",
            assessment_type="CONFIRMED_OBSERVATION"
        )

        latest = database.get_latest_assessments_by_category()
        self.assertEqual(latest["Device / Windows Security"]["assessment_type"], "CONFIRMED_OBSERVATION")

        cmp_res = database.compare_latest_with_previous("Device / Windows Security")
        self.assertIsNotNone(cmp_res)
        self.assertEqual(cmp_res["delta"], 20)

        trends = database.get_score_trends("Device / Windows Security")
        self.assertEqual([t["score"] for t in trends], [60, 80])

        unresolved = database.get_findings(status="UNRESOLVED")
        self.assertEqual(len(unresolved), 1)
        finding_id = unresolved[0]["id"]
        self.assertTrue(database.update_finding_status(finding_id, "RESOLVED"))
        self.assertEqual(len(database.get_findings(status="UNRESOLVED")), 0)
        self.assertEqual(len(database.get_findings(status="RESOLVED")), 1)

        stats = database.get_database_stats()
        self.assertEqual(stats["total_assessments"], 2)
        self.assertEqual(stats["resolved_findings"], 1)

    def test_compare_two_assessments_and_last_timestamp(self):
        self.assertIsNone(database.get_last_assessment_timestamp())
        id1 = database.save_assessment("Account Security", 45, "HIGH", "No MFA", "Enable MFA")
        id2 = database.save_assessment("Account Security", 90, "LOW", "MFA active", "Maintain MFA")
        self.assertIsNotNone(database.get_last_assessment_timestamp())

        improved = database.compare_two_assessments(id1, id2)
        self.assertIsNotNone(improved)
        self.assertEqual(improved["verdict"], "IMPROVED")
        self.assertEqual(improved["score_delta"], 45)

        deteriorated = database.compare_two_assessments(id2, id1)
        self.assertEqual(deteriorated["verdict"], "DETERIORATED")
        self.assertEqual(deteriorated["score_delta"], -45)


if __name__ == "__main__":
    unittest.main()
