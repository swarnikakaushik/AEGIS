"""Unified Risk Intelligence Engine for AEGIS.

Scoring Direction Convention (Explicit):
- **Safety Score (0-100):** HIGHER scores indicate BETTER security (lower risk).
  - 75 - 100 -> LOW RISK
  - 50 - 74  -> MEDIUM RISK
  - 0  - 49  -> HIGH RISK
  - None     -> UNKNOWN / UNASSESSED
- **Risk Exposure (0-100):** Computed as `100 - Safety Score` where higher
  values represent greater exposure to security risks.

Enforces transparent weighted calculations across four equal-weight pillars:
- App Permissions (25%)
- Account Security (25%)
- Browser Extensions (25%)
- Device / Windows Security (25%)

Prevents double-counting by deduplicating findings and recommendations per pillar.
"""

from typing import Any, Dict, List, Optional

SCORE_DIRECTION_DOC = (
    "AEGIS uses a 0-100 Safety Score where HIGHER scores represent BETTER security "
    "(75-100 = LOW risk, 50-74 = MEDIUM risk, 0-49 = HIGH risk). "
    "Complementary Risk Exposure is computed as (100 - Safety Score)."
)

CATEGORY_WEIGHTS: Dict[str, float] = {
    "App Permissions": 0.25,
    "Account Security": 0.25,
    "Browser Extensions": 0.25,
    "Device / Windows Security": 0.25
}

# Standard Category Normalization Map
CATEGORY_MAP: Dict[str, str] = {
    "App Permissions": "App Permissions",
    "PermissionGuard": "App Permissions",
    "Account Security": "Account Security",
    "Extension Security": "Browser Extensions",
    "Extension Scanner": "Browser Extensions",
    "Browser Extensions": "Browser Extensions",
    "Device Security": "Device / Windows Security",
    "Windows Security": "Device / Windows Security",
    "Windows Security Scanner": "Device / Windows Security",
    "Device / Windows Security": "Device / Windows Security"
}


def classify_risk(score: Optional[float]) -> str:
    """Classify a 0-100 Safety Score into standard AEGIS risk tiers.

    Higher Safety Scores correspond to lower risk.
    """
    if score is None:
        return "UNKNOWN"
    if score >= 75.0:
        return "LOW"
    elif score >= 50.0:
        return "MEDIUM"
    return "HIGH"


def _to_unique_list(value: Any) -> List[str]:
    """Normalize string (semicolon-delimited) or list into a deduplicated list."""
    if value is None:
        return []
    raw_items = (
        [str(v).strip() for v in value]
        if isinstance(value, list)
        else (
            [item.strip() for item in value.split(";")]
            if isinstance(value, str)
            else [str(value).strip()]
        )
    )
    seen = set()
    unique: List[str] = []
    for item in raw_items:
        if not item:
            continue
        key = item.lower()
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _is_issue_finding(text: str) -> bool:
    """Return True if a finding string describes an issue/anomaly rather than a pass."""
    lower = text.lower()
    pass_markers = (
        "secure practice:",
        "confirmed enabled",
        "positive habit:",
        "[justified]",
        "no permissions requested",
        "sourced from an official browser store"
    )
    return not any(marker in lower for marker in pass_markers)


class UnifiedRiskEngine:
    """Centralized risk intelligence engine ensuring consistent, non-duplicated scoring."""

    def __init__(self, weights: Optional[Dict[str, float]] = None):
        self.weights = dict(weights) if weights else dict(CATEGORY_WEIGHTS)

    @staticmethod
    def normalize_assessments(
        category_assessments: Dict[str, Dict[str, Any]]
    ) -> Dict[str, Dict[str, Any]]:
        """Normalize category aliases into the 4 canonical AEGIS pillars.

        If both an alias and canonical entry exist, prefers CONFIRMED_OBSERVATION
        or the record with the newer id.
        """
        normalized: Dict[str, Dict[str, Any]] = {}
        for raw_cat, data in category_assessments.items():
            if not isinstance(data, dict):
                continue
            norm_cat = CATEGORY_MAP.get(raw_cat, raw_cat)
            if norm_cat not in normalized:
                normalized[norm_cat] = data
            else:
                existing = normalized[norm_cat]
                new_type = data.get("assessment_type", "SELF_REPORTED")
                old_type = existing.get("assessment_type", "SELF_REPORTED")
                if new_type == "CONFIRMED_OBSERVATION" and old_type != "CONFIRMED_OBSERVATION":
                    normalized[norm_cat] = data
                elif (data.get("id") or 0) > (existing.get("id") or 0):
                    normalized[norm_cat] = data
        return normalized

    def calculate_overall_score(
        self,
        category_assessments: Dict[str, Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Calculate overall digital safety score from available category assessments."""
        normalized_assessments = self.normalize_assessments(category_assessments)

        total_weight = 0.0
        weighted_score_sum = 0.0
        category_breakdowns = []
        confirmed_count = 0
        self_reported_count = 0

        for category, target_weight in self.weights.items():
            if category in normalized_assessments and normalized_assessments[category].get("score") is not None:
                item = normalized_assessments[category]
                score = max(0.0, min(100.0, float(item["score"])))
                rounded_score = round(score)
                risk_level = classify_risk(rounded_score)
                assessment_type = item.get("assessment_type", "SELF_REPORTED")

                if assessment_type == "CONFIRMED_OBSERVATION":
                    confirmed_count += 1
                else:
                    self_reported_count += 1

                total_weight += target_weight
                weighted_score_sum += score * target_weight

                category_breakdowns.append({
                    "category": category,
                    "score": rounded_score,
                    "risk_exposure": 100 - rounded_score,
                    "risk_level": risk_level,
                    "weight": target_weight,
                    "weighted_contribution": round(score * target_weight, 2),
                    "assessment_type": assessment_type,
                    "status": "ASSESSED",
                    "findings": _to_unique_list(item.get("findings")),
                    "recommendations": _to_unique_list(item.get("recommendations")),
                    "created_at": item.get("created_at")
                })
            else:
                category_breakdowns.append({
                    "category": category,
                    "score": None,
                    "risk_exposure": None,
                    "risk_level": "UNASSESSED",
                    "weight": target_weight,
                    "weighted_contribution": 0.0,
                    "assessment_type": "NONE",
                    "status": "UNASSESSED",
                    "findings": [],
                    "recommendations": [],
                    "created_at": None
                })

        assessed_categories = confirmed_count + self_reported_count
        total_categories = len(self.weights)
        coverage_percent = round((assessed_categories / total_categories) * 100) if total_categories > 0 else 0

        if total_weight > 0:
            normalized_score = round(weighted_score_sum / total_weight)
            risk_exposure = 100 - normalized_score
            overall_risk = classify_risk(normalized_score)
            explanation = (
                f"Overall Safety Score is {normalized_score}/100 (Risk Exposure: {risk_exposure}/100, "
                f"{overall_risk} risk). Computed via re-normalized weighted average across "
                f"{assessed_categories} of {total_categories} security pillars ({coverage_percent}% coverage): "
                f"{confirmed_count} automated observation(s) and {self_reported_count} user evaluation(s)."
            )
        else:
            normalized_score = None
            risk_exposure = None
            overall_risk = "UNASSESSED"
            explanation = (
                "No security pillars have been assessed yet (0% coverage). "
                "Complete an assessment module to compute your Safety Score."
            )

        return {
            "overall_score": normalized_score,
            "risk_exposure": risk_exposure,
            "risk_level": overall_risk,
            "coverage_percent": coverage_percent,
            "assessed_count": assessed_categories,
            "total_categories": total_categories,
            "confirmed_observations_count": confirmed_count,
            "self_reported_count": self_reported_count,
            "category_breakdowns": category_breakdowns,
            "explanation": explanation,
            "score_direction_doc": SCORE_DIRECTION_DOC
        }

    @staticmethod
    def compute_risk_distribution(summary: Dict[str, Any]) -> Dict[str, int]:
        """Count pillars across LOW, MEDIUM, HIGH, and UNASSESSED risk tiers."""
        dist = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "UNASSESSED": 0}
        for b in summary.get("category_breakdowns", []):
            tier = b.get("risk_level", "UNASSESSED")
            if tier in dist:
                dist[tier] += 1
            else:
                dist["UNASSESSED"] += 1
        return dist

    @staticmethod
    def aggregate_recommendations(
        category_assessments: Dict[str, Dict[str, Any]],
        tracked_findings: Optional[List[Dict[str, Any]]] = None
    ) -> List[Dict[str, Any]]:
        """Extract, deduplicate, match with findings, and prioritize recommendations."""
        normalized = UnifiedRiskEngine.normalize_assessments(category_assessments)
        all_recs: List[Dict[str, Any]] = []
        seen_rec_keys = set()

        tracked_by_cat: Dict[str, List[Dict[str, Any]]] = {}
        for tf in (tracked_findings or []):
            t_cat = CATEGORY_MAP.get(tf.get("category", ""), tf.get("category", ""))
            tracked_by_cat.setdefault(t_cat, []).append(tf)

        for category, data in normalized.items():
            recs = _to_unique_list(data.get("recommendations"))
            all_findings = _to_unique_list(data.get("findings"))
            issue_findings = [f for f in all_findings if _is_issue_finding(f)]
            candidate_findings = issue_findings if issue_findings else all_findings

            for idx, rec in enumerate(recs):
                dedup_key = (category, rec.lower())
                if dedup_key in seen_rec_keys:
                    continue
                seen_rec_keys.add(dedup_key)

                rec_upper = rec.upper()
                if "PRIORITY HIGH" in rec_upper or "CRITICAL" in rec_upper:
                    priority = "HIGH"
                elif "PRIORITY MEDIUM" in rec_upper or "WARNING" in rec_upper:
                    priority = "MEDIUM"
                elif "PRIORITY LOW" in rec_upper:
                    priority = "LOW"
                else:
                    cat_risk = data.get("risk_level", classify_risk(data.get("score")))
                    priority = "HIGH" if cat_risk == "HIGH" else ("MEDIUM" if cat_risk == "MEDIUM" else "LOW")

                associated_finding = "Identified during security assessment."
                rec_tokens = {w.strip(".,:;()'\"").lower() for w in rec.split() if len(w) > 4}
                best_overlap = 0
                for f in candidate_findings:
                    f_tokens = {w.strip(".,:;()'\"").lower() for w in f.split() if len(w) > 4}
                    overlap = len(rec_tokens & f_tokens)
                    if overlap > best_overlap:
                        best_overlap = overlap
                        associated_finding = f
                if best_overlap == 0 and idx < len(candidate_findings):
                    associated_finding = candidate_findings[idx]

                # Determine resolution status from tracked findings if present
                resolution_status = "ACTIVE"
                cat_tracked = tracked_by_cat.get(category, [])
                if cat_tracked:
                    matching = [
                        tf for tf in cat_tracked
                        if (tf.get("recommendation") or "").strip().lower() == rec.lower()
                        or (tf.get("title") or "").strip().lower() in associated_finding.lower()
                    ]
                    if matching:
                        resolution_status = (
                            "UNRESOLVED"
                            if any(m.get("status") == "UNRESOLVED" for m in matching)
                            else "RESOLVED"
                        )
                    elif priority in ("HIGH", "MEDIUM"):
                        resolution_status = "UNRESOLVED"
                elif priority in ("HIGH", "MEDIUM"):
                    resolution_status = "UNRESOLVED"
                else:
                    resolution_status = "MONITORING"

                all_recs.append({
                    "category": category,
                    "source_module": category,
                    "priority": priority,
                    "severity": priority,
                    "title": associated_finding,
                    "action": rec,
                    "finding": associated_finding,
                    "resolution_status": resolution_status,
                    "why_it_matters": (
                        "Addresses a high-impact control gap that could allow unauthorized access or data exposure."
                        if priority == "HIGH"
                        else (
                            "Reduces unnecessary attack surface and strengthens security posture."
                            if priority == "MEDIUM"
                            else "Reinforces defensive hygiene and ongoing monitoring."
                        )
                    )
                })

        priority_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        all_recs.sort(key=lambda x: (priority_rank.get(x["priority"], 3), x["category"]))
        return all_recs
