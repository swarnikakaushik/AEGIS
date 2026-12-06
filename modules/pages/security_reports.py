"""Page 8: Reports — Executive Preview & Downloadable AEGIS PDF Generation."""

from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from modules.ml_engine import get_ml_pipeline
from modules.pdf_report import generate_security_report_pdf
from modules.ui_components import get_merged_posture


def render_security_reports_page() -> None:
    """Render Reports preview and downloadable AEGIS PDF export."""
    st.markdown('<div class="section-title">📄 AEGIS Security Reports</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="section-desc">Generate and download a branded AEGIS PDF report summarizing your '
        'Safety Score, assessment coverage, module-wise results, findings, recommendations, and limitations.</div>',
        unsafe_allow_html=True
    )

    summary, recommendations, unresolved = get_merged_posture()
    pipeline = get_ml_pipeline()

    c1, c2 = st.columns([2, 1])
    with c1:
        report_title = st.text_input(
            "Report Title",
            value="AEGIS Personal Digital Safety Assessment Report"
        )
    with c2:
        include_ml = st.checkbox("Include ML Benchmark Summary", value=True)

    st.divider()

    st.markdown("### 📋 Report Content Preview")
    p1, p2, p3 = st.columns(3)
    score_val = f"{summary['overall_score']}/100" if summary["overall_score"] is not None else "Unassessed"
    p1.metric("Overall Safety Score", score_val, summary["risk_level"])
    p2.metric("Assessment Coverage", f"{summary['coverage_percent']}%")
    p3.metric("Recommendations Queued", len(recommendations))

    breakdown_rows = [
        {
            "Pillar": b["category"],
            "Score": f"{b['score']}/100" if b["score"] is not None else "Unassessed",
            "Risk Tier": b["risk_level"],
            "Source": b["assessment_type"].replace("_", " ").title()
        }
        for b in summary["category_breakdowns"]
    ]
    st.dataframe(pd.DataFrame(breakdown_rows), width="stretch", hide_index=True)

    if summary["overall_score"] is None:
        st.warning(
            "No pillars are currently assessed. The generated PDF will reflect an Unassessed baseline "
            "(0% coverage) along with explicit assessment limitations."
        )

    pdf_bytes = generate_security_report_pdf(
        summary=summary,
        recommendations=recommendations,
        unresolved_findings=unresolved,
        ml_metrics=pipeline.metrics if include_ml else None,
        report_title=report_title
    )

    filename = f"AEGIS_Security_Report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M')}.pdf"
    st.download_button(
        label="⬇️ Download AEGIS PDF Report",
        data=pdf_bytes,
        file_name=filename,
        mime="application/pdf",
        type="primary"
    )
