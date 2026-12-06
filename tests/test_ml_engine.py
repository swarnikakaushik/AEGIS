"""Unit tests for AEGIS Machine Learning Pipeline."""

import unittest
from modules.ml_engine import (
    FEATURE_COLUMNS,
    PermissionMLPipeline,
    generate_benchmark_dataset
)


class TestMLEngine(unittest.TestCase):

    def setUp(self):
        self.pipeline = PermissionMLPipeline()

    def test_benchmark_dataset_quality_and_schema(self):
        df = generate_benchmark_dataset()
        self.assertEqual(len(df), 240)
        self.assertIn("is_high_risk", df.columns)
        for col in FEATURE_COLUMNS:
            self.assertIn(col, df.columns)

        # Ensure no null/NaN values
        self.assertEqual(df.isnull().sum().sum(), 0)

        # Check balanced classes
        class_counts = df["is_high_risk"].value_counts()
        self.assertIn(0, class_counts)
        self.assertIn(1, class_counts)
        # Verify both classes are well-represented
        self.assertGreater(class_counts[0], 50)
        self.assertGreater(class_counts[1], 50)

    def test_pipeline_train_and_evaluate(self):
        metrics = self.pipeline.train_and_evaluate(test_size=0.25, random_state=42)
        self.assertTrue(self.pipeline.is_trained)
        self.assertIsNotNone(self.pipeline.model)

        # Verify train/test separation (240 total: 180 train, 60 test)
        self.assertEqual(metrics["train_samples"], 180)
        self.assertEqual(metrics["test_samples"], 60)

        # Verify metrics exist and meet reasonable performance bounds
        self.assertGreaterEqual(metrics["accuracy"], 0.85)
        self.assertGreaterEqual(metrics["precision"], 0.80)
        self.assertGreaterEqual(metrics["recall"], 0.80)
        self.assertGreaterEqual(metrics["f1_score"], 0.80)

        # Verify 2x2 confusion matrix
        cm = metrics["confusion_matrix"]
        self.assertEqual(len(cm), 2)
        self.assertEqual(len(cm[0]), 2)
        self.assertEqual(cm[0][0] + cm[0][1] + cm[1][0] + cm[1][1], 60)

    def test_predict_instance_high_risk_flashlight(self):
        # Anomalous flashlight requesting critical permissions
        pred = self.pipeline.predict_instance(
            permissions=["Accessibility", "SMS", "Location", "Contacts"],
            app_purpose="Flashlight Utility"
        )
        self.assertEqual(pred["prediction"], "HIGH RISK")
        self.assertEqual(pred["predicted_class"], 1)
        self.assertGreater(pred["probability_high_risk"], 0.6)
        self.assertLess(pred["risk_score_ml"], 40)
        self.assertGreater(len(pred["shap_contributions"]), 0)

    def test_predict_instance_low_risk_calculator(self):
        # Benign calculator requesting no permissions
        pred = self.pipeline.predict_instance(
            permissions=[],
            app_purpose="Calculator"
        )
        self.assertEqual(pred["prediction"], "LOW RISK")
        self.assertEqual(pred["predicted_class"], 0)
        self.assertLess(pred["probability_high_risk"], 0.4)
        self.assertGreater(pred["risk_score_ml"], 60)

    def test_feature_importances(self):
        importances = self.pipeline.get_feature_importances()
        self.assertEqual(len(importances), len(FEATURE_COLUMNS))
        total_importance = sum(i["importance"] for i in importances)
        # Should sum to approximately 1.0
        self.assertAlmostEqual(total_importance, 1.0, places=2)


if __name__ == "__main__":
    unittest.main()
