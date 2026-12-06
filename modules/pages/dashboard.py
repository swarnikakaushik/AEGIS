"""Page 1: Overview — Executive Security Posture, Visual Analytics, and Priority Actions."""

import pandas as pd
import plotly.express as px
import streamlit as st

from modules.database import get_assessment_history, get_score_trends
from modules.risk_engine import UnifiedRiskEngine
from modules.ui_components import (
    get_merged_posture,
    navigate_to,
    render_category_bar_chart,
    render_coverage_chart,
    render_gauge_chart,
    render_risk_distribution_chart
)


def render_dashboard_page() -> None:
    """Render the AEGIS Overview dashboard with full visual analytics and empty-state guidance."""
    st.markdown('<div class="section-title">📊 Security Posture Overview</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="section-desc">Unified personal digital safety intelligence across all four security pillars. '
        'Higher Safety Scores (0–100) indicate stronger security posture.</div>',
        unsafe_allow_html=True
    )

    summary, recommendations, unresolved = get_merged_posture()
    risk_dist = UnifiedRiskEngine.compute_risk_distribution(summary)

    # Top KPI Metrics Row
    m1, m2, m3, m4 = st.columns(4)
    with m1:
        score_display = f"{summary['overall_score']}/100" if summary["overall_score"] is not None else "Unassessed"
        badge_cls = f"badge-{summary['risk_level'].lower()}"
        st.markdown(f"""
        <div class="metric-card">
            <h4>Overall Safety Score</h4>
            <div class="metric-value" style="color: #22D3EE;">{score_display}</div>
            <div style="margin-top: 8px;"><span class="badge {badge_cls}">{summary['risk_level']}</span></div>
        </div>
        """, unsafe_allow_html=True)

    with m2:
        st.markdown(f"""
        <div class="metric-card">
            <h4>Assessment Coverage</h4>
            <div class="metric-value">{summary['coverage_percent']}%</div>
            <div class="metric-sub">{summary['assessed_count']} of {summary['total_categories']} pillars assessed</div>
        </div>
        """, unsafe_allow_html=True)

    with m3:
        st.markdown(f"""
        <div class="metric-card">
            <h4>Automated Observations</h4>
            <div class="metric-value" style="color: #34D399;">{summary['confirmed_observations_count']}</div>
            <div class="metric-sub">Direct OS & browser manifest checks</div>
        </div>
        """, unsafe_allow_html=True)

    with m4:
        st.markdown(f"""
        <div class="metric-card">
            <h4>Open Unresolved Findings</h4>
            <div class="metric-value" style="color: #FBBF24;">{len(unresolved)}</div>
            <div class="metric-sub">{summary['self_reported_count']} self-reported pillar(s)</div>
        </div>
        """, unsafe_allow_html=True)

    # Explicit Empty State when 0% assessed
    if summary["overall_score"] is None:
        st.markdown("""
        <div class="empty-state-box">
            <h3 style="margin:0 0 6px 0; color:#F8FAFC;">🛡️ Posture Currently Unassessed (0% Coverage)</h3>
            <p style="margin:0 0 10px 0; color:#CBD5E1; font-size:0.92rem;">
                AEGIS has not evaluated any security pillars yet and never assumes unverified controls are secure.
                Begin by running an automated Windows or Browser scan, or complete a self-reported assessment below:
            </p>
        </div>
        """, unsafe_allow_html=True)
        b1, b2, b3, b4 = st.columns(4)
        if b1.button("💻 Start Device Security Scan", type="primary", width="stretch"):
            navigate_to("Device Security")
        if b2.button("🔑 Assess Account Security", width="stretch"):
            navigate_to("Account Security")
        if b3.button("🔐 Launch PermissionGuard", width="stretch"):
            navigate_to("PermissionGuard")
        if b4.button("🌐 Scan Browser Extensions", width="stretch"):
            navigate_to("Extension Scanner")
    else:
        st.info(f"ℹ️ {summary['explanation']}")

    st.divider()

    # Visual Analytics Row 1: Gauge + Pillar Comparison
    r1_c1, r1_c2 = st.columns([1, 1.35])
    with r1_c1:
        st.plotly_chart(
            render_gauge_chart(summary["overall_score"], "Overall Safety Score"),
            width="stretch"
        )
    with r1_c2:
        st.plotly_chart(
            render_category_bar_chart(summary["category_breakdowns"]),
            width="stretch"
        )

    # Visual Analytics Row 2: Risk Distribution + Assessment Coverage + Historical Safety Trend
    r2_c1, r2_c2, r2_c3 = st.columns([1, 1, 1.4])
    with r2_c1:
        st.plotly_chart(render_risk_distribution_chart(risk_dist), width="stretch")
    with r2_c2:
        st.plotly_chart(render_coverage_chart(summary), width="stretch")
    with r2_c3:
        trends = get_score_trends()
        if trends:
            df_trend = pd.DataFrame(trends)
            df_trend["Run"] = df_trend.apply(lambda r: f"#{r['id']} ({r['created_at']})", axis=1)
            fig_trend = px.line(
                df_trend,
                x="Run",
                y="score",
                color="category",
                markers=True,
                title="<b>Historical Safety Trend</b>",
                labels={"score": "Safety Score", "category": "Pillar"}
            )
            fig_trend.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#F8FAFC"),
                yaxis=dict(range=[0, 105], gridcolor="#1E293B"),
                xaxis=dict(gridcolor="#1E293B", showticklabels=False),
                margin=dict(l=12, r=12, t=42, b=18),
                height=255
            )
            st.plotly_chart(fig_trend, width="stretch")
        else:
            st.markdown("""
            <div class="metric-card" style="height:245px; display:flex; flex-direction:column; justify-content:center; align-items:center; text-align:center;">
                <h4>Historical Safety Trend</h4>
                <div style="color:#94A3B8; font-size:0.9rem;">
                    Save two or more assessments to plot longitudinal score trajectories.
                </div>
            </div>
            """, unsafe_allow_html=True)

    st.divider()

    # Module-wise Results Grid
    st.markdown("### 🏛️ Module-Wise Results")
    pcols = st.columns(4)
    pillar_icons = {
        "App Permissions": "🔐",
        "Account Security": "🔑",
        "Browser Extensions": "🌐",
        "Device / Windows Security": "💻"
    }

    for col, p in zip(pcols, summary["category_breakdowns"]):
        icon = pillar_icons.get(p["category"], "🛡️")
        s = p["score"]
        status_text = f"{s}/100" if s is not None else "Unassessed"
        badge = f"badge-{p['risk_level'].lower()}"
        with col:
            st.markdown(f"""
            <div class="metric-card">
                <div style="font-size: 1.35rem; margin-bottom: 6px;">{icon}</div>
                <h4>{p['category']}</h4>
                <div style="font-size: 1.45rem; font-weight: 800; color: #F8FAFC; margin-bottom: 8px;">
                    {status_text}
                </div>
                <span class="badge {badge}">{p['risk_level']}</span>
                <div class="metric-sub">
                    Weight: {int(p['weight'] * 100)}% • {p['assessment_type'].replace('_', ' ').title()}
                </div>
            </div>
            """, unsafe_allow_html=True)

    st.divider()

    # Priority Recommendations (with Title, Severity, Explanation, Source Module, Action, Resolution Status)
    st.markdown("### 🎯 Priority Recommendations")
    if recommendations:
        for rec in recommendations[:10]:
            pri = rec["priority"].lower()
            res_status = rec.get("resolution_status", "ACTIVE")
            res_badge = f"badge-{res_status.lower()}"
            st.markdown(f"""
            <div class="rec-card {pri}">
                <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;">
                    <span style="font-weight: 700; color: #F8FAFC;">{rec['title']}</span>
                    <div style="display: flex; gap: 6px; align-items: center;">
                        <span class="badge badge-unknown">SOURCE: {rec['source_module']}</span>
                        <span class="badge badge-{pri}">SEVERITY: {rec['severity']}</span>
                        <span class="badge {res_badge}">STATUS: {res_status}</span>
                    </div>
                </div>
                <div style="color: #22D3EE; font-weight: 600; margin-top: 8px;">Recommended Action: {rec['action']}</div>
                <div style="color: #CBD5E1; font-size: 0.85rem; margin-top: 4px;"><b>Explanation:</b> {rec['why_it_matters']}</div>
            </div>
            """, unsafe_allow_html=True)
    else:
        st.info("No priority recommendations queued yet. Complete and save assessments in any security module to generate verified actions.")

    st.divider()
    st.markdown("### ⏱️ Recent Assessment Activity")
    recent = get_assessment_history(limit=5)
    if recent:
        df_recent = pd.DataFrame(
            recent,
            columns=["ID", "Category", "Score", "Risk Level", "Findings", "Recommendations", "Timestamp"]
        )
        st.dataframe(
            df_recent[["ID", "Category", "Score", "Risk Level", "Timestamp"]],
            width="stretch",
            hide_index=True
        )
    else:
        st.caption("No historical assessment records stored in `aegis.db` yet.")
