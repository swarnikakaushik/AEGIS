"""Page 6: Risk Intelligence — Transparent Scoring Engine and ML/SHAP Lab."""

import pandas as pd
import plotly.express as px
import streamlit as st

from modules.ml_engine import DATASET_DOCUMENTATION, get_ml_pipeline
from modules.risk_engine import SCORE_DIRECTION_DOC
from modules.ui_components import get_merged_posture


def render_risk_intelligence_page() -> None:
    """Render Risk Intelligence: deterministic scoring methodology and ML/SHAP lab."""
    st.markdown('<div class="section-title">🧠 Risk Intelligence Engine & ML Lab</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="section-desc">Inspect transparent scoring weights, module-wise risk contributions, '
        'deduplicated findings, and our separated Random Forest + SHAP classification pipeline.</div>',
        unsafe_allow_html=True
    )

    summary, recommendations, _ = get_merged_posture()

    tab_scoring, tab_ml = st.tabs([
        "📐 Risk Scoring Methodology",
        "🤖 ML & SHAP Explainability Lab"
    ])

    with tab_scoring:
        st.info(f"📘 **Scoring Direction Convention:** {SCORE_DIRECTION_DOC}")

        c1, c2, c3 = st.columns(3)
        c1.metric("LOW Risk Tier", "75 – 100", "Strong Defensive Baseline")
        c2.metric("MEDIUM Risk Tier", "50 – 74", "Review & Tighten Controls")
        c3.metric("HIGH Risk Tier", "0 – 49", "Immediate Action Recommended")

        st.divider()
        st.markdown("#### 🏛️ Module-Wise Risk Contributions & Weights")

        rows = []
        for b in summary["category_breakdowns"]:
            rows.append({
                "Security Pillar": b["category"],
                "Safety Score": f"{b['score']}/100" if b["score"] is not None else "Unassessed",
                "Risk Exposure": f"{b['risk_exposure']}/100" if b["risk_exposure"] is not None else "N/A",
                "Risk Tier": b["risk_level"],
                "Pillar Weight": f"{int(b['weight'] * 100)}%",
                "Weighted Score Contribution": b["weighted_contribution"],
                "Source Type": b["assessment_type"].replace("_", " ").title(),
                "Unique Findings": len(b.get("findings", []))
            })
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

        st.markdown("#### 🔍 Individual Pillar Findings (Deduplicated)")
        has_any = False
        for b in summary["category_breakdowns"]:
            if b["findings"]:
                has_any = True
                with st.expander(f"{b['category']} — {b['score']}/100 ({b['risk_level']} RISK)"):
                    for f in b["findings"]:
                        st.markdown(f"• {f}")
        if not has_any:
            st.caption("No pillar findings recorded yet.")

        st.markdown("#### 🎯 Prioritized Remediation Queue")
        if recommendations:
            for r in recommendations:
                st.markdown(
                    f"- **[PRIORITY {r['priority']} | {r['resolution_status']}] ({r['source_module']})** {r['action']}"
                )
        else:
            st.caption("Complete one or more assessment modules to populate prioritized recommendations.")

    with tab_ml:
        st.markdown("""
        <div class="privacy-notice">
            <b>⚠️ Separation of Rule Engine vs. ML Model:</b> Deterministic security scoring in AEGIS uses
            transparent rule-based logic. The Random Forest model below is an <b>academic ML classifier</b>
            trained on the synthetic <code>AAPR-v1</code> benchmark dataset (240 permission profiles) to demonstrate
            explainable AI (SHAP) in cybersecurity.
        </div>
        """, unsafe_allow_html=True)

        pipeline = get_ml_pipeline()
        metrics = pipeline.metrics

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Test Accuracy", f"{round(metrics['accuracy'] * 100, 1)}%")
        m2.metric("Precision", f"{round(metrics['precision'] * 100, 1)}%")
        m3.metric("Recall", f"{round(metrics['recall'] * 100, 1)}%")
        m4.metric("F1-Score", f"{round(metrics['f1_score'] * 100, 1)}%")
        m5.metric("ROC-AUC", f"{round(metrics.get('roc_auc', 0) * 100, 1)}%")

        st.caption(
            f"5-Fold Stratified Cross-Validation Accuracy on Training Split ({metrics['train_samples']} samples): "
            f"**{round(metrics.get('cv_accuracy_mean', 0) * 100, 1)}% ± {round(metrics.get('cv_accuracy_std', 0) * 100, 1)}%**"
        )

        st.divider()
        chart_col1, chart_col2 = st.columns(2)
        with chart_col1:
            st.markdown("#### 🎯 Held-Out Test Confusion Matrix")
            st.caption(f"Evaluated on {metrics['test_samples']} held-out benchmark instances:")
            cm = metrics["confusion_matrix"]
            cm_labels = ["Low Risk (0)", "High Risk (1)"]
            fig_cm = px.imshow(
                cm,
                labels=dict(x="Predicted Class", y="Actual Ground Truth", color="Samples"),
                x=cm_labels,
                y=cm_labels,
                text_auto=True,
                color_continuous_scale="Blues"
            )
            fig_cm.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#F8FAFC"),
                height=300
            )
            st.plotly_chart(fig_cm, width="stretch")

        with chart_col2:
            st.markdown("#### 🌲 Global Feature Importances")
            importances = pipeline.get_feature_importances()
            df_imp = pd.DataFrame(importances)
            fig_imp = px.bar(
                df_imp,
                x="importance",
                y="feature",
                orientation="h",
                color="importance",
                color_continuous_scale="Teal"
            )
            fig_imp.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#F8FAFC"),
                height=300,
                yaxis=dict(autorange="reversed"),
                margin=dict(l=10, r=10, t=10, b=10)
            )
            st.plotly_chart(fig_imp, width="stretch")

        with st.expander("📄 Dataset Specification, Features, Training Process & Limitations", expanded=True):
            st.markdown(f"""
            - **Dataset Name:** `{DATASET_DOCUMENTATION['name']}`
            - **Origin:** {DATASET_DOCUMENTATION['origin']}
            - **Size & Split:** {DATASET_DOCUMENTATION['size']} ({metrics['train_samples']} train / {metrics['test_samples']} test)
            - **Features:** {DATASET_DOCUMENTATION['features']}
            - **Training Process:** {DATASET_DOCUMENTATION['training_process']}
            - **Target:** `{DATASET_DOCUMENTATION['target']}`
            - **Limitations:** {DATASET_DOCUMENTATION['limitations']}
            """)

        st.markdown("#### 🧪 Interactive ML Prediction Sandbox")
        s1, s2 = st.columns(2)
        with s1:
            test_perms = st.multiselect(
                "Declared Sandbox Permissions",
                ["Accessibility", "SMS", "Call Logs", "Camera", "Microphone", "Location", "Contacts", "Files"],
                default=["Accessibility", "SMS"],
                key="ri_sandbox_perms"
            )
        with s2:
            test_purpose = st.selectbox(
                "Application Category",
                ["Utility / Flashlight / Calculator", "Messaging / Chat", "Maps / GPS Navigation", "Camera / Photo"],
                key="ri_sandbox_purpose"
            )

        if st.button("Run ML Sandbox Prediction", key="ri_sandbox_btn"):
            pred = pipeline.predict_instance(test_perms, test_purpose)
            color = "#EF4444" if pred["predicted_class"] == 1 else "#10B981"
            st.markdown(f"""
            <div class="metric-card">
                <h4>ML Prediction: <span style="color: {color};">{pred['prediction']}</span></h4>
                <div>High-Risk Anomaly Probability: <b>{round(pred['probability_high_risk'] * 100, 1)}%</b></div>
                <div>ML Derived Safety Score: <b>{pred['risk_score_ml']}/100</b></div>
            </div>
            """, unsafe_allow_html=True)
