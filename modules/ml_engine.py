"""Machine Learning Pipeline for AEGIS Permission Risk Classification.

Clearly separated from the deterministic rule-based engine (`modules/assessments.py`).
Implements an explainable Random Forest classifier trained on a documented,
synthetically generated academic benchmark dataset (`AAPR-v1`).

Includes:
- Synthetic benchmark dataset (`AAPR-v1`, 240 profiles) with explicit provenance & limitations
- Stratified train/test split (75% train / 25% test, no data leakage)
- Held-out evaluation metrics (Accuracy, Precision, Recall, F1, ROC-AUC, Confusion Matrix)
- 5-fold stratified cross-validation score on training data
- Local feature explanations via TreeSHAP (`shap.TreeExplainer`)
"""

import re
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split

try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False


FEATURE_COLUMNS = [
    "perm_accessibility",
    "perm_sms",
    "perm_call_logs",
    "perm_camera",
    "perm_microphone",
    "perm_location",
    "perm_contacts",
    "perm_files",
    "cat_utility_tool",
    "cat_messaging",
    "cat_navigation",
    "cat_media_camera"
]

DATASET_DOCUMENTATION = {
    "name": "AEGIS Academic Permission Risk Benchmark (AAPR-v1)",
    "origin": "Synthetic benchmark generated via deterministic probabilistic sampling (seed=42)",
    "description": (
        "Synthetically generated academic benchmark dataset (240 profiles across 4 application "
        "categories: Utility/Tool, Messaging, Navigation, and Media/Camera) modeling permission-purpose "
        "alignment patterns inspired by Android privilege-escalation literature."
    ),
    "size": "240 structured binary feature vectors (12 features + 1 binary target)",
    "features": (
        "8 binary permission indicators (Accessibility, SMS, Call Logs, Camera, Microphone, "
        "Location, Contacts, Files) + 4 one-hot application category indicators."
    ),
    "training_process": (
        "Stratified 75/25 train/test split (180 train / 60 test), RandomForestClassifier "
        "(n_estimators=100, max_depth=5, class_weight='balanced', random_state=42)."
    ),
    "target": "is_high_risk (Binary: 0 = Proportionate / Low Risk, 1 = Excessive / Purpose Anomaly)",
    "limitations": (
        "Synthetic static-feature benchmark for B.Tech academic demonstration only. "
        "Only models 4 app categories and 8 permissions; runtime behavior, network payloads, "
        "and real app-store telemetry are not represented. Unseen categories (e.g., Finance) "
        "fall back to the general utility baseline."
    )
}


def generate_benchmark_dataset() -> pd.DataFrame:
    """Generate the documented AAPR-v1 synthetic academic benchmark dataset."""
    records = []
    rng = np.random.RandomState(42)

    # 1. Utility / Calculator / Flashlight apps
    for _ in range(60):
        is_anomaly = rng.choice([0, 1], p=[0.4, 0.6])
        if is_anomaly:
            records.append({
                "perm_accessibility": rng.choice([0, 1], p=[0.7, 0.3]),
                "perm_sms": rng.choice([0, 1], p=[0.5, 0.5]),
                "perm_call_logs": rng.choice([0, 1], p=[0.6, 0.4]),
                "perm_camera": rng.choice([0, 1], p=[0.5, 0.5]),
                "perm_microphone": rng.choice([0, 1], p=[0.6, 0.4]),
                "perm_location": rng.choice([0, 1], p=[0.4, 0.6]),
                "perm_contacts": rng.choice([0, 1], p=[0.4, 0.6]),
                "perm_files": rng.choice([0, 1], p=[0.3, 0.7]),
                "cat_utility_tool": 1,
                "cat_messaging": 0,
                "cat_navigation": 0,
                "cat_media_camera": 0,
                "is_high_risk": 1
            })
        else:
            records.append({
                "perm_accessibility": 0,
                "perm_sms": 0,
                "perm_call_logs": 0,
                "perm_camera": 0,
                "perm_microphone": 0,
                "perm_location": 0,
                "perm_contacts": 0,
                "perm_files": rng.choice([0, 1], p=[0.8, 0.2]),
                "cat_utility_tool": 1,
                "cat_messaging": 0,
                "cat_navigation": 0,
                "cat_media_camera": 0,
                "is_high_risk": 0
            })

    # 2. Messaging apps
    for _ in range(60):
        is_anomaly = rng.choice([0, 1], p=[0.7, 0.3])
        if is_anomaly:
            records.append({
                "perm_accessibility": 1,
                "perm_sms": rng.choice([0, 1], p=[0.3, 0.7]),
                "perm_call_logs": 1,
                "perm_camera": 1,
                "perm_microphone": 1,
                "perm_location": 1,
                "perm_contacts": 1,
                "perm_files": 1,
                "cat_utility_tool": 0,
                "cat_messaging": 1,
                "cat_navigation": 0,
                "cat_media_camera": 0,
                "is_high_risk": 1
            })
        else:
            records.append({
                "perm_accessibility": 0,
                "perm_sms": rng.choice([0, 1], p=[0.7, 0.3]),
                "perm_call_logs": 0,
                "perm_camera": rng.choice([0, 1], p=[0.1, 0.9]),
                "perm_microphone": rng.choice([0, 1], p=[0.1, 0.9]),
                "perm_location": rng.choice([0, 1], p=[0.7, 0.3]),
                "perm_contacts": 1,
                "perm_files": 1,
                "cat_utility_tool": 0,
                "cat_messaging": 1,
                "cat_navigation": 0,
                "cat_media_camera": 0,
                "is_high_risk": 0
            })

    # 3. Navigation / Maps apps
    for _ in range(60):
        is_anomaly = rng.choice([0, 1], p=[0.65, 0.35])
        if is_anomaly:
            records.append({
                "perm_accessibility": rng.choice([0, 1], p=[0.6, 0.4]),
                "perm_sms": 1,
                "perm_call_logs": rng.choice([0, 1], p=[0.5, 0.5]),
                "perm_camera": 0,
                "perm_microphone": 0,
                "perm_location": 1,
                "perm_contacts": 1,
                "perm_files": rng.choice([0, 1], p=[0.5, 0.5]),
                "cat_utility_tool": 0,
                "cat_messaging": 0,
                "cat_navigation": 1,
                "cat_media_camera": 0,
                "is_high_risk": 1
            })
        else:
            records.append({
                "perm_accessibility": 0,
                "perm_sms": 0,
                "perm_call_logs": 0,
                "perm_camera": rng.choice([0, 1], p=[0.8, 0.2]),
                "perm_microphone": 0,
                "perm_location": 1,
                "perm_contacts": 0,
                "perm_files": rng.choice([0, 1], p=[0.4, 0.6]),
                "cat_utility_tool": 0,
                "cat_messaging": 0,
                "cat_navigation": 1,
                "cat_media_camera": 0,
                "is_high_risk": 0
            })

    # 4. Media / Camera / Photo editor apps
    for _ in range(60):
        is_anomaly = rng.choice([0, 1], p=[0.6, 0.4])
        if is_anomaly:
            records.append({
                "perm_accessibility": rng.choice([0, 1], p=[0.7, 0.3]),
                "perm_sms": 1,
                "perm_call_logs": 1,
                "perm_camera": 1,
                "perm_microphone": 1,
                "perm_location": 1,
                "perm_contacts": 1,
                "perm_files": 1,
                "cat_utility_tool": 0,
                "cat_messaging": 0,
                "cat_navigation": 0,
                "cat_media_camera": 1,
                "is_high_risk": 1
            })
        else:
            records.append({
                "perm_accessibility": 0,
                "perm_sms": 0,
                "perm_call_logs": 0,
                "perm_camera": 1,
                "perm_microphone": rng.choice([0, 1], p=[0.4, 0.6]),
                "perm_location": 0,
                "perm_contacts": 0,
                "perm_files": 1,
                "cat_utility_tool": 0,
                "cat_messaging": 0,
                "cat_navigation": 0,
                "cat_media_camera": 1,
                "is_high_risk": 0
            })

    return pd.DataFrame(records)


def _match_category_flags(app_purpose: str) -> Tuple[int, int, int, int, bool]:
    """Map an application purpose string to the 4 trained ML category flags via word patterns."""
    purpose_lower = app_purpose.lower().strip() if app_purpose else ""
    tokens = re.findall(r"[a-z]+", purpose_lower)

    def has_prefix(prefixes: Tuple[str, ...]) -> bool:
        return any(tok.startswith(p) for tok in tokens for p in prefixes)

    cat_utility = 1 if has_prefix(("calc", "tool", "flash", "clock", "util")) else 0
    cat_msg = 1 if has_prefix(("messag", "chat", "social", "comm", "call", "voip")) else 0
    cat_nav = 1 if has_prefix(("nav", "map", "gps", "travel")) else 0
    cat_media = 1 if has_prefix(("cam", "photo", "video", "edit", "audio", "music")) else 0

    matched_known = bool(cat_utility or cat_msg or cat_nav or cat_media)
    if not matched_known:
        cat_utility = 1

    return cat_utility, cat_msg, cat_nav, cat_media, matched_known


class PermissionMLPipeline:
    """Random Forest pipeline for academic evaluation of application permission risk."""

    def __init__(self):
        self.model: Optional[RandomForestClassifier] = None
        self.feature_names = FEATURE_COLUMNS
        self.dataset_info = DATASET_DOCUMENTATION
        self.metrics: Dict[str, Any] = {}
        self.explainer: Optional[Any] = None
        self.is_trained: bool = False
        self.X_train: Optional[pd.DataFrame] = None
        self.X_test: Optional[pd.DataFrame] = None
        self.y_train: Optional[pd.Series] = None
        self.y_test: Optional[pd.Series] = None

    def train_and_evaluate(self, test_size: float = 0.25, random_state: int = 42) -> Dict[str, Any]:
        """Split synthetic benchmark data, train Random Forest, and compute honest metrics."""
        df = generate_benchmark_dataset()

        X = df[self.feature_names]
        y = df["is_high_risk"]

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )

        self.X_train = X_train
        self.X_test = X_test
        self.y_train = y_train
        self.y_test = y_test

        clf = RandomForestClassifier(
            n_estimators=100,
            max_depth=5,
            random_state=random_state,
            class_weight="balanced"
        )
        clf.fit(X_train, y_train)
        self.model = clf

        y_pred = clf.predict(X_test)
        y_proba = clf.predict_proba(X_test)[:, 1]

        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, zero_division=0)
        rec = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)
        roc_auc = roc_auc_score(y_test, y_proba)
        cm = confusion_matrix(y_test, y_pred).tolist()

        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=random_state)
        cv_scores = cross_val_score(clf, X_train, y_train, cv=cv, scoring="accuracy")

        if SHAP_AVAILABLE:
            try:
                self.explainer = shap.TreeExplainer(clf)
            except Exception:
                self.explainer = None

        self.metrics = {
            "accuracy": round(float(acc), 4),
            "precision": round(float(prec), 4),
            "recall": round(float(rec), 4),
            "f1_score": round(float(f1), 4),
            "roc_auc": round(float(roc_auc), 4),
            "cv_accuracy_mean": round(float(cv_scores.mean()), 4),
            "cv_accuracy_std": round(float(cv_scores.std()), 4),
            "confusion_matrix": cm,
            "train_samples": len(X_train),
            "test_samples": len(X_test),
            "class_distribution": {
                "train_low_risk": int((y_train == 0).sum()),
                "train_high_risk": int((y_train == 1).sum()),
                "test_low_risk": int((y_test == 0).sum()),
                "test_high_risk": int((y_test == 1).sum())
            }
        }
        self.is_trained = True
        return self.metrics

    def encode_input(
        self,
        permissions: List[str],
        app_purpose: str = ""
    ) -> pd.DataFrame:
        """Convert permissions and purpose string into model feature vector."""
        cat_utility, cat_msg, cat_nav, cat_media, _ = _match_category_flags(app_purpose)

        feature_dict = {
            "perm_accessibility": 1 if "Accessibility" in permissions else 0,
            "perm_sms": 1 if "SMS" in permissions else 0,
            "perm_call_logs": 1 if "Call Logs" in permissions else 0,
            "perm_camera": 1 if "Camera" in permissions else 0,
            "perm_microphone": 1 if "Microphone" in permissions else 0,
            "perm_location": 1 if "Location" in permissions else 0,
            "perm_contacts": 1 if "Contacts" in permissions else 0,
            "perm_files": 1 if "Files" in permissions else 0,
            "cat_utility_tool": cat_utility,
            "cat_messaging": cat_msg,
            "cat_navigation": cat_nav,
            "cat_media_camera": cat_media
        }

        return pd.DataFrame([feature_dict])[self.feature_names]

    def predict_instance(
        self,
        permissions: List[str],
        app_purpose: str = ""
    ) -> Dict[str, Any]:
        """Predict risk classification for an application and generate SHAP explanations."""
        if not self.is_trained or self.model is None:
            self.train_and_evaluate()

        _, _, _, _, matched_known_category = _match_category_flags(app_purpose)
        X_inst = self.encode_input(permissions, app_purpose)
        pred_class = int(self.model.predict(X_inst)[0])
        probabilities = self.model.predict_proba(X_inst)[0]
        prob_high_risk = float(probabilities[1])
        prob_low_risk = float(probabilities[0])

        shap_contributions = []
        if self.explainer is not None:
            try:
                shap_values = self.explainer.shap_values(X_inst)
                if isinstance(shap_values, list):
                    vals = shap_values[1][0]
                elif hasattr(shap_values, "shape") and len(shap_values.shape) == 3:
                    vals = shap_values[0, :, 1]
                else:
                    vals = shap_values[0]

                for feat, val, feature_val in zip(self.feature_names, vals, X_inst.iloc[0]):
                    if abs(val) > 0.001 or feature_val == 1:
                        clean_name = feat.replace("perm_", "Permission: ").replace("cat_", "Category: ").replace("_", " ").title()
                        shap_contributions.append({
                            "feature": clean_name,
                            "raw_feature": feat,
                            "feature_value": int(feature_val),
                            "shap_value": round(float(val), 4),
                            "direction": "Pushes toward High Risk" if val > 0 else "Pushes toward Low Risk"
                        })
                shap_contributions.sort(key=lambda x: abs(x["shap_value"]), reverse=True)
            except Exception:
                shap_contributions = []

        return {
            "prediction": "HIGH RISK" if pred_class == 1 else "LOW RISK",
            "predicted_class": pred_class,
            "probability_high_risk": round(prob_high_risk, 4),
            "probability_low_risk": round(prob_low_risk, 4),
            "risk_score_ml": round((1.0 - prob_high_risk) * 100),
            "shap_contributions": shap_contributions,
            "feature_vector": X_inst.to_dict(orient="records")[0],
            "matched_known_category": matched_known_category,
            "category_note": (
                None if matched_known_category
                else "Purpose outside the 4 trained ML categories; evaluated against the general utility baseline."
            )
        }

    def get_feature_importances(self) -> List[Dict[str, Any]]:
        """Return global feature importances of the trained Random Forest."""
        if not self.is_trained or self.model is None:
            self.train_and_evaluate()

        importances = self.model.feature_importances_
        results = []
        for feat, imp in zip(self.feature_names, importances):
            clean_name = feat.replace("perm_", "Permission: ").replace("cat_", "Category: ").replace("_", " ").title()
            results.append({
                "feature": clean_name,
                "importance": round(float(imp), 4)
            })
        results.sort(key=lambda x: x["importance"], reverse=True)
        return results


_pipeline_instance: Optional[PermissionMLPipeline] = None


def get_ml_pipeline() -> PermissionMLPipeline:
    """Get or initialize the cached ML pipeline."""
    global _pipeline_instance
    if _pipeline_instance is None:
        _pipeline_instance = PermissionMLPipeline()
        _pipeline_instance.train_and_evaluate()
    return _pipeline_instance
