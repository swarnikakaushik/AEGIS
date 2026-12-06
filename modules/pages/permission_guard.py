"""Page 2: PermissionGuard — Application Permission & Purpose Analyzer."""

import pandas as pd
import plotly.express as px
import streamlit as st

from modules.assessments import SENSITIVE_PERMISSIONS, assess_permissions
from modules.ml_engine import get_ml_pipeline
from modules.ui_components import (
    render_permission_contribution_chart,
    save_and_sync_assessment
)


def render_permission_guard_page() -> None:
    """Render PermissionGuard with contextual explanations, risk contributions, and ML comparison."""
    st.markdown('<div class="section-title">🔐 PermissionGuard — Application Risk Analyzer</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="section-desc">Analyze declared permissions against an application\'s stated purpose. '
        'Sensitive permissions are evaluated contextually rather than automatically labeled malicious.</div>',
        unsafe_allow_html=True
    )

    with st.expander("ℹ️ Permission Risk Categories & Contextual Scoring", expanded=False):
        st.markdown("""
        - **Contextual Necessity:** A *Navigation / Maps* app requesting `Location` is functionally justified (residual exposure only).
        - **Purpose Anomaly:** A *Flashlight* or *Calculator* requesting `Contacts`, `SMS`, or `Location` triggers an excessive-access penalty.
        - **Dual Engine:** Compares transparent deterministic rules against the experimental Random Forest + SHAP classifier.
        """)

    col_in1, col_in2 = st.columns(2)
    with col_in1:
        app_name = st.text_input(
            "Application Name",
            value="Flashlight Pro",
            placeholder="e.g., Google Maps, Bitwarden, Torch"
        )
        common_purposes = [
            "Utility / Calculator / Flashlight",
            "Navigation / Maps / GPS",
            "Messaging / Communication / Social",
            "Camera / Photo & Video Editor",
            "Document / Scanner Utility",
            "Audio / Music Recorder",
            "Fitness / Health Tracker",
            "Finance / Banking",
            "Other / Custom"
        ]
        purpose_choice = st.selectbox("Application Category / Functional Purpose", common_purposes)
        if purpose_choice == "Other / Custom":
            effective_purpose = st.text_input("Describe Application Purpose", placeholder="e.g., offline note taking")
        else:
            effective_purpose = purpose_choice

    with col_in2:
        selected_permissions = st.multiselect(
            "Declared Permissions Requested by Application",
            list(SENSITIVE_PERMISSIONS.keys()),
            default=["Location", "Contacts"]
        )

    if st.button("🚀 Analyze Application Permissions", type="primary"):
        with st.spinner("Evaluating contextual rules and running ML + SHAP inference..."):
            rule_result = assess_permissions(
                permissions=selected_permissions,
                app_purpose=effective_purpose,
                app_name=app_name
            )
            pipeline = get_ml_pipeline()
            ml_pred = pipeline.predict_instance(
                permissions=selected_permissions,
                app_purpose=effective_purpose
            )
        st.session_state["pg_last_eval"] = {
            "rule_result": rule_result,
            "ml_pred": ml_pred
        }

    eval_data = st.session_state.get("pg_last_eval")
    if eval_data:
        rule_result = eval_data["rule_result"]
        ml_pred = eval_data["ml_pred"]

        st.divider()
        st.markdown("### ⚖️ Rule-Based vs. ML Evaluation")
        cmp1, cmp2 = st.columns(2)

        with cmp1:
            score = rule_result["score"]
            risk_level = rule_result["risk_level"]
            badge_class = f"badge-{risk_level.lower()}"
            st.markdown(f"""
            <div class="metric-card">
                <div style="display: flex; justify-content: space-between; align-items: center;">
                    <span style="font-weight: 700; color: #F8FAFC;">Rule-Based PermissionGuard</span>
                    <span class="badge {badge_class}">{risk_level} RISK</span>
                </div>
                <div class="metric-value" style="color: #38BDF8; margin-top: 8px;">{score}/100</div>
                <div class="metric-sub">Safety Score • Risk Points: {rule_result['risk_points']}</div>
            </div>
            """, unsafe_allow_html=True)

        with cmp2:
            ml_prob = ml_pred["probability_high_risk"]
            ml_badge = "badge-high" if ml_pred["predicted_class"] == 1 else "badge-low"
            st.markdown(f"""
            <div class="metric-card">
                <div style="display: flex; justify-content: space-between; align-items: center;">
                    <span style="font-weight: 700; color: #F8FAFC;">Random Forest Classifier (AAPR-v1)</span>
                    <span class="badge {ml_badge}">{ml_pred['prediction']}</span>
                </div>
                <div class="metric-value" style="color: #34D399; margin-top: 8px;">
                    {round(ml_prob * 100, 1)}% <span style="font-size: 0.9rem; color: #94A3B8;">Anomaly Prob.</span>
                </div>
                <div class="metric-sub">ML Derived Safety Score: {ml_pred['risk_score_ml']}/100</div>
            </div>
            """, unsafe_allow_html=True)
            if ml_pred.get("category_note"):
                st.caption(f"ℹ️ {ml_pred['category_note']}")

        details = rule_result.get("details", [])
        if details:
            st.divider()
            c_chart, c_shap = st.columns(2)
            with c_chart:
                fig_contrib = render_permission_contribution_chart(details)
                if fig_contrib is not None:
                    st.plotly_chart(fig_contrib, width="stretch")

            with c_shap:
                st.markdown("##### 🔍 SHAP Feature Explanations (ML Model)")
                shap_items = ml_pred.get("shap_contributions", [])
                if shap_items:
                    df_shap = pd.DataFrame(shap_items)
                    fig_shap = px.bar(
                        df_shap,
                        x="shap_value",
                        y="feature",
                        orientation="h",
                        color="shap_value",
                        color_continuous_scale=["#10B981", "#F59E0B", "#EF4444"],
                        labels={"shap_value": "SHAP Impact", "feature": "Feature"}
                    )
                    fig_shap.update_layout(
                        paper_bgcolor="rgba(0,0,0,0)",
                        plot_bgcolor="rgba(0,0,0,0)",
                        font=dict(color="#F8FAFC"),
                        height=250,
                        margin=dict(l=10, r=10, t=10, b=10)
                    )
                    st.plotly_chart(fig_shap, width="stretch")
                else:
                    st.caption("Zero active risk feature contributions for this permission vector.")

            st.markdown("#### 📋 Individual Permission Breakdown & Context")
            for det in details:
                status_badge = "badge-low" if det["is_justified"] else "badge-high"
                sev_badge = f"badge-{det['severity'].lower()}"
                with st.expander(f"{det['permission']} — {det['status_label']} ({det['effective_points']} pts / {det['contribution_percent']}%)"):
                    st.markdown(f"""
                    <div style="display:flex; gap:8px; margin-bottom:8px;">
                        <span class="badge {status_badge}">{det['status_label']}</span>
                        <span class="badge {sev_badge}">SEVERITY: {det['severity']}</span>
                        <span class="badge badge-unknown">{det['risk_category']}</span>
                    </div>
                    """, unsafe_allow_html=True)
                    st.write(f"**Capability:** {det['description']}")
                    st.write(f"**Why it is sensitive:** {det['why_sensitive']}")
                    st.write(f"**Context Verdict:** {det['rationale']} *(Base: {det['base_points']} pts → Effective: {det['effective_points']} pts)*")
                    st.info(f"💡 {det['recommendation']}")

        st.markdown("#### 💡 Consolidated Recommendations")
        for r in rule_result.get("recommendations", []):
            st.info(r)

        if st.button("💾 Save PermissionGuard Assessment", key="btn_save_pg"):
            save_and_sync_assessment(
                category="App Permissions",
                score=rule_result["score"],
                risk_level=rule_result["risk_level"],
                findings=rule_result["findings"],
                recommendations=rule_result["recommendations"],
                assessment_type="SELF_REPORTED",
                structured_findings=rule_result.get("structured_findings")
            )
            st.success("✅ PermissionGuard assessment saved to `aegis.db`!")
