"""Shared UI components, enterprise SOC styling, SVG logo, and Plotly visualizations for AEGIS."""

from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from modules.assistant import ask_security_assistant, get_ai_config
from modules.database import (
    get_findings,
    get_last_assessment_timestamp,
    get_latest_assessments_by_category,
    save_assessment,
)
from modules.risk_engine import CATEGORY_MAP, UnifiedRiskEngine, classify_risk


def html_block(s: str) -> str:
    """Strip indentation and blank lines so Markdown won't treat HTML as code."""
    return "\n".join(line.strip() for line in s.splitlines() if line.strip())


AEGIS_SHIELD_SVG = """
<svg width="44" height="44" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg" aria-label="AEGIS Shield Logo">
  <defs>
    <linearGradient id="aegisShieldGrad" x1="6" y1="4" x2="42" y2="44" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#22D3EE"/>
      <stop offset="55%" stop-color="#3B82F6"/>
      <stop offset="100%" stop-color="#8B5CF6"/>
    </linearGradient>
    <linearGradient id="aegisInnerGrad" x1="12" y1="10" x2="36" y2="38" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#0EA5E9" stop-opacity="0.32"/>
      <stop offset="100%" stop-color="#6366F1" stop-opacity="0.12"/>
    </linearGradient>
  </defs>
  <path d="M24 3L7 10.2V22.8C7 33.9 14.3 42.9 24 45.5C33.7 42.9 41 33.9 41 22.8V10.2L24 3Z"
        fill="url(#aegisInnerGrad)" stroke="url(#aegisShieldGrad)" stroke-width="2.4" stroke-linejoin="round"/>
  <path d="M24 9.5L13 14.2V22.6C13 30.2 17.7 36.6 24 38.8C30.3 36.6 35 30.2 35 22.6V14.2L24 9.5Z"
        fill="rgba(6, 182, 212, 0.08)" stroke="rgba(56, 189, 248, 0.45)" stroke-width="1.2"/>
  <path d="M18.5 24.2L22.3 28L30.2 19.6" stroke="#22D3EE" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""

AEGIS_SIDEBAR_SVG = """
<svg width="28" height="28" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M24 3L7 10.2V22.8C7 33.9 14.3 42.9 24 45.5C33.7 42.9 41 33.9 41 22.8V10.2L24 3Z"
        fill="rgba(6, 182, 212, 0.16)" stroke="#22D3EE" stroke-width="2.6" stroke-linejoin="round"/>
  <path d="M18.5 24.2L22.3 28L30.2 19.6" stroke="#38BDF8" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def inject_custom_css() -> None:
    """Apply the AEGIS midnight-navy / cyan / teal / subtle-violet SOC SaaS theme."""
    st.markdown(html_block("""
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

        :root {
            --bg-canvas: #040814;
            --bg-midnight: #080F24;
            --bg-surface: rgba(13, 21, 41, 0.78);
            --border-subtle: rgba(148, 163, 184, 0.16);
            --border-glow: rgba(34, 211, 238, 0.36);
            --cyan-accent: #22D3EE;
            --cool-blue: #3B82F6;
            --teal-accent: #14B8A6;
            --violet-subtle: rgba(139, 92, 246, 0.14);
            --text-primary: #F8FAFC;
            --text-secondary: #CBD5E1;
            --text-muted: #94A3B8;
        }

        html, body, [class*="css"] {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        }

        .stApp {
            background:
                radial-gradient(circle at 88% 8%, rgba(139, 92, 246, 0.11), transparent 36%),
                radial-gradient(circle at 12% 6%, rgba(6, 182, 212, 0.11), transparent 38%),
                radial-gradient(circle at 50% 100%, rgba(37, 99, 235, 0.08), transparent 45%),
                #040814;
            color: var(--text-primary);
        }

        /* Sidebar Navigation */
        section[data-testid="stSidebar"] {
            background: linear-gradient(180deg, #060B19 0%, #091126 100%);
            border-right: 1px solid rgba(56, 189, 248, 0.14);
        }

        section[data-testid="stSidebar"] .stRadio > div[role="radiogroup"] {
            gap: 5px;
        }

        section[data-testid="stSidebar"] .stRadio > div[role="radiogroup"] > label {
            background: rgba(15, 23, 42, 0.45);
            border: 1px solid rgba(148, 163, 184, 0.12);
            border-radius: 10px;
            padding: 9px 12px;
            margin: 0;
            transition: all 0.18s ease;
        }

        section[data-testid="stSidebar"] .stRadio > div[role="radiogroup"] > label:hover {
            border-color: rgba(34, 211, 238, 0.45);
            background: rgba(6, 182, 212, 0.10);
        }

        /* Active-page sidebar indicator */
        section[data-testid="stSidebar"] .stRadio > div[role="radiogroup"] > label:has(input:checked) {
            background: linear-gradient(90deg, rgba(6, 182, 212, 0.22) 0%, rgba(59, 130, 246, 0.12) 100%);
            border: 1px solid rgba(34, 211, 238, 0.55);
            border-left: 4px solid #22D3EE;
            box-shadow: 0 4px 16px rgba(6, 182, 212, 0.15);
        }

        /* Top Executive Header */
        .aegis-header {
            background: linear-gradient(135deg, rgba(10, 17, 36, 0.92) 0%, rgba(15, 25, 50, 0.86) 60%, rgba(22, 24, 52, 0.84) 100%);
            backdrop-filter: blur(14px);
            -webkit-backdrop-filter: blur(14px);
            border: 1px solid rgba(56, 189, 248, 0.22);
            border-top: 2px solid #22D3EE;
            border-radius: 16px;
            padding: 18px 24px;
            margin-bottom: 18px;
            box-shadow: 0 12px 32px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.04);
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 16px;
        }

        .aegis-brand-wrap {
            display: flex;
            align-items: center;
            gap: 14px;
        }

        .aegis-wordmark {
            color: #F8FAFC;
            font-size: 1.85rem;
            font-weight: 800;
            letter-spacing: 0.08em;
            line-height: 1.05;
            margin: 0;
        }

        .aegis-tagline {
            color: #38BDF8;
            font-size: 0.9rem;
            font-weight: 500;
            letter-spacing: 0.02em;
            margin-top: 3px;
        }

        .aegis-meta-cluster {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
        }

        .aegis-pill {
            background: rgba(15, 23, 42, 0.8);
            border: 1px solid rgba(56, 189, 248, 0.28);
            color: #E2E8F0;
            padding: 6px 12px;
            border-radius: 9999px;
            font-size: 0.76rem;
            font-weight: 600;
            font-family: 'JetBrains Mono', monospace;
        }

        .aegis-pill-live {
            background: rgba(20, 184, 166, 0.14);
            border-color: rgba(20, 184, 166, 0.45);
            color: #5EEAD4;
        }

        /* Glassmorphism KPI & Metric Cards */
        .metric-card {
            background: linear-gradient(180deg, rgba(15, 23, 42, 0.82) 0%, rgba(9, 15, 31, 0.88) 100%);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(148, 163, 184, 0.15);
            border-radius: 14px;
            padding: 18px 20px;
            margin-bottom: 14px;
            transition: transform 0.18s ease, border-color 0.18s ease, box-shadow 0.18s ease;
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.32);
        }

        .metric-card:hover {
            border-color: rgba(34, 211, 238, 0.48);
            transform: translateY(-2px);
            box-shadow: 0 10px 26px rgba(6, 182, 212, 0.14);
        }

        .metric-card h4 {
            color: #94A3B8;
            font-size: 0.74rem;
            text-transform: uppercase;
            letter-spacing: 0.95px;
            margin: 0 0 8px 0;
            font-weight: 600;
        }

        .metric-value {
            font-size: 1.9rem;
            font-weight: 800;
            color: #F8FAFC;
            line-height: 1.15;
        }

        .metric-sub {
            color: #94A3B8;
            font-size: 0.81rem;
            margin-top: 6px;
        }

        /* Risk Badges */
        .badge {
            display: inline-block;
            padding: 3px 10px;
            border-radius: 9999px;
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 0.55px;
            text-transform: uppercase;
        }
        .badge-low, .badge-secure, .badge-pass, .badge-resolved, .badge-improved {
            background-color: rgba(16, 185, 129, 0.14);
            color: #34D399;
            border: 1px solid rgba(16, 185, 129, 0.50);
        }
        .badge-medium, .badge-warning, .badge-unresolved, .badge-active {
            background-color: rgba(245, 158, 11, 0.14);
            color: #FBBF24;
            border: 1px solid rgba(245, 158, 11, 0.50);
        }
        .badge-high, .badge-critical, .badge-fail, .badge-deteriorated {
            background-color: rgba(239, 68, 68, 0.14);
            color: #F87171;
            border: 1px solid rgba(239, 68, 68, 0.50);
        }
        .badge-unknown, .badge-unassessed, .badge-monitoring, .badge-unchanged {
            background-color: rgba(148, 163, 184, 0.14);
            color: #CBD5E1;
            border: 1px solid rgba(100, 116, 139, 0.50);
        }

        /* Priority Recommendation Card */
        .rec-card {
            background: rgba(11, 18, 36, 0.82);
            border: 1px solid rgba(148, 163, 184, 0.14);
            border-left: 4px solid #22D3EE;
            border-radius: 10px;
            padding: 15px 18px;
            margin-bottom: 12px;
            box-shadow: 0 4px 14px rgba(0, 0, 0, 0.24);
        }
        .rec-card.high { border-left-color: #EF4444; }
        .rec-card.medium { border-left-color: #F59E0B; }
        .rec-card.low { border-left-color: #10B981; }

        /* Privacy & Empty-State Callouts */
        .privacy-notice {
            background: linear-gradient(135deg, rgba(13, 21, 41, 0.88), rgba(20, 22, 48, 0.78));
            border: 1px solid rgba(56, 189, 248, 0.22);
            border-left: 3px solid #22D3EE;
            border-radius: 10px;
            padding: 13px 17px;
            color: #CBD5E1;
            font-size: 0.87rem;
            margin: 12px 0 18px 0;
        }

        .empty-state-box {
            background: linear-gradient(135deg, rgba(13, 21, 41, 0.90), rgba(18, 24, 52, 0.85));
            border: 1px dashed rgba(56, 189, 248, 0.35);
            border-radius: 14px;
            padding: 22px 24px;
            margin: 14px 0;
        }

        .section-title {
            font-size: 1.48rem;
            font-weight: 700;
            color: #F8FAFC;
            letter-spacing: -0.02em;
            margin-bottom: 4px;
        }

        .section-desc {
            color: #94A3B8;
            font-size: 0.92rem;
            margin-bottom: 16px;
        }
    </style>
    """), unsafe_allow_html=True)


def navigate_to(section_key: str) -> None:
    """Programmatically switch the active AEGIS navigation page.

    The sidebar radio owns the ``active_nav`` key, and Streamlit forbids changing
    a widget's key after the widget has been created in the same run. So we store
    a pending page here; app.py applies it before the radio is created on the rerun.
    """
    st.session_state["_pending_nav"] = section_key
    st.rerun()


def render_top_banner(summary: Optional[Dict[str, Any]] = None) -> None:
    """Render the custom AEGIS shield logo, wordmark, tagline, status, timestamp, and quick nav."""
    last_ts = get_last_assessment_timestamp() or "No assessments recorded"
    assessed = (summary or {}).get("assessed_count", 0)
    status_label = f"ACTIVE • {assessed}/4 PILLARS" if assessed > 0 else "READY • UNASSESSED"

    st.markdown(
        html_block(f"""
        <div class="aegis-header">
            <div class="aegis-brand-wrap">
                {AEGIS_SHIELD_SVG}
                <div>
                    <div class="aegis-wordmark">AEGIS</div>
                    <div class="aegis-tagline">Personal Digital Safety Intelligence</div>
                </div>
            </div>
            <div class="aegis-meta-cluster">
                <span class="aegis-pill aegis-pill-live">● SYSTEM: {status_label}</span>
                <span class="aegis-pill">LAST ASSESSMENT: {last_ts}</span>
                <span class="aegis-pill">MODE: LOCAL-FIRST • READ-ONLY</span>
            </div>
        </div>
        """),
        unsafe_allow_html=True,
    )

    # Header navigation quick controls
    q1, q2, q3, q4, _spacer = st.columns([1.1, 1.2, 1.1, 1.2, 3.4])
    if q1.button("📊 Overview", key="hdr_nav_overview", width="stretch"):
        navigate_to("Overview")
    if q2.button("💻 Device Scan", key="hdr_nav_device", width="stretch"):
        navigate_to("Device Security")
    if q3.button("📄 Reports", key="hdr_nav_reports", width="stretch"):
        navigate_to("Reports")
    if q4.button("💬 Assistant", key="hdr_nav_assistant", width="stretch"):
        navigate_to("AEGIS Assistant")


def get_merged_posture() -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Load DB + session assessments and compute unified risk posture & deduplicated recommendations."""
    db_latest = get_latest_assessments_by_category()
    merged: Dict[str, Dict[str, Any]] = {}
    for cat, item in db_latest.items():
        norm_cat = CATEGORY_MAP.get(cat, cat)
        merged[norm_cat] = item

    for cat, item in st.session_state.get("latest_results", {}).items():
        norm_cat = CATEGORY_MAP.get(cat, cat)
        merged[norm_cat] = item

    engine = UnifiedRiskEngine()
    summary = engine.calculate_overall_score(merged)
    all_tracked = get_findings()
    unresolved = [f for f in all_tracked if f.get("status") == "UNRESOLVED"]
    recommendations = engine.aggregate_recommendations(merged, tracked_findings=all_tracked)
    return summary, recommendations, unresolved


def save_and_sync_assessment(
    category: str,
    score: int,
    risk_level: str,
    findings: List[str],
    recommendations: List[str],
    assessment_type: str = "SELF_REPORTED",
    structured_findings: Optional[List[Dict[str, Any]]] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> int:
    """Persist assessment to SQLite with canonical category and sync session state."""
    canonical_category = CATEGORY_MAP.get(category, category)
    findings_str = "; ".join(findings) if isinstance(findings, list) else str(findings)
    recs_str = "; ".join(recommendations) if isinstance(recommendations, list) else str(recommendations)

    row_id = save_assessment(
        category=canonical_category,
        score=score,
        risk_level=risk_level,
        findings=findings_str,
        recommendations=recs_str,
        assessment_type=assessment_type,
        structured_findings=structured_findings,
        metadata=metadata,
    )

    st.session_state.latest_results[canonical_category] = {
        "id": row_id,
        "category": canonical_category,
        "score": score,
        "risk_level": risk_level,
        "findings": findings,
        "recommendations": recommendations,
        "assessment_type": assessment_type,
    }
    return row_id


def render_gauge_chart(score: Optional[int], title: str = "Overall Safety Score") -> go.Figure:
    """Render an interactive semi-circular gauge chart for safety scores."""
    val = score if score is not None else 0
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=val,
        domain={"x": [0, 1], "y": [0, 1]},
        title={"text": f"<b>{title}</b>", "font": {"size": 15, "color": "#F8FAFC"}},
        number={
            "font": {"size": 38, "color": "#22D3EE"},
            "suffix": "/100" if score is not None else " (Unassessed)",
        },
        gauge={
            "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": "#64748B"},
            "bar": {"color": "#22D3EE", "thickness": 0.28},
            "bgcolor": "#0F172A",
            "borderwidth": 1,
            "bordercolor": "#334155",
            "steps": [
                {"range": [0, 49], "color": "rgba(239, 68, 68, 0.25)"},
                {"range": [50, 74], "color": "rgba(245, 158, 11, 0.25)"},
                {"range": [75, 100], "color": "rgba(16, 185, 129, 0.25)"},
            ],
            "threshold": {
                "line": {"color": "#F8FAFC", "width": 3},
                "thickness": 0.75,
                "value": val,
            },
        },
    ))
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#F8FAFC"},
        margin=dict(l=18, r=18, t=42, b=16),
        height=255,
    )
    return fig


def render_category_bar_chart(breakdowns: List[Dict[str, Any]]) -> go.Figure:
    """Render a horizontal bar chart comparing pillar Safety Scores."""
    categories = [b["category"] for b in breakdowns]
    scores = [b["score"] if b["score"] is not None else 0 for b in breakdowns]
    colors = []
    texts = []
    for b in breakdowns:
        s = b["score"]
        if s is None:
            colors.append("#475569")
            texts.append("Unassessed")
        elif s >= 75:
            colors.append("#10B981")
            texts.append(f"{s}/100 (LOW)")
        elif s >= 50:
            colors.append("#F59E0B")
            texts.append(f"{s}/100 (MED)")
        else:
            colors.append("#EF4444")
            texts.append(f"{s}/100 (HIGH)")

    fig = go.Figure(go.Bar(
        x=scores,
        y=categories,
        orientation="h",
        marker=dict(color=colors, line=dict(color="#1E293B", width=1.2)),
        text=texts,
        textposition="auto",
    ))
    fig.update_layout(
        title="<b>Security Pillar Comparison</b>",
        title_font=dict(color="#F8FAFC", size=15),
        xaxis=dict(range=[0, 105], gridcolor="#1E293B", color="#94A3B8", title="Safety Score (Higher = Safer)"),
        yaxis=dict(color="#F8FAFC", autorange="reversed"),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=18, t=42, b=20),
        height=255,
    )
    return fig


def render_risk_distribution_chart(dist: Dict[str, int]) -> go.Figure:
    """Render a donut chart showing distribution of pillars across risk tiers."""
    labels = ["Low Risk", "Medium Risk", "High Risk", "Unassessed"]
    values = [dist.get("LOW", 0), dist.get("MEDIUM", 0), dist.get("HIGH", 0), dist.get("UNASSESSED", 0)]
    colors = ["#10B981", "#F59E0B", "#EF4444", "#64748B"]

    fig = go.Figure(data=[go.Pie(
        labels=labels,
        values=values,
        hole=0.58,
        marker=dict(colors=colors, line=dict(color="#040814", width=2)),
        textinfo="label+value",
        textfont=dict(color="#F8FAFC", size=11),
    )])
    fig.update_layout(
        title="<b>Risk Distribution Across Pillars</b>",
        title_font=dict(color="#F8FAFC", size=15),
        showlegend=False,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=12, r=12, t=42, b=12),
        height=255,
    )
    return fig


def render_coverage_chart(summary: Dict[str, Any]) -> go.Figure:
    """Render a breakdown chart of Assessment Coverage (Automated vs Self-Reported vs Unassessed)."""
    automated = summary.get("confirmed_observations_count", 0)
    self_rep = summary.get("self_reported_count", 0)
    unassessed = max(0, summary.get("total_categories", 4) - (automated + self_rep))

    fig = go.Figure(go.Bar(
        x=["Automated Scans", "Self-Reported", "Unassessed"],
        y=[automated, self_rep, unassessed],
        marker=dict(color=["#22D3EE", "#3B82F6", "#475569"]),
        text=[automated, self_rep, unassessed],
        textposition="auto",
    ))
    fig.update_layout(
        title="<b>Assessment Coverage Breakdown</b>",
        title_font=dict(color="#F8FAFC", size=15),
        yaxis=dict(range=[0, 4.5], dtick=1, gridcolor="#1E293B", color="#94A3B8", title="Pillars"),
        xaxis=dict(color="#F8FAFC"),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=12, r=12, t=42, b=18),
        height=255,
    )
    return fig


def render_permission_contribution_chart(details: List[Dict[str, Any]]) -> Optional[go.Figure]:
    """Render horizontal bar chart showing individual permission risk contributions."""
    if not details:
        return None
    df = pd.DataFrame(details)
    color_map = {"CRITICAL": "#EF4444", "HIGH": "#F97316", "MEDIUM": "#F59E0B", "LOW": "#10B981"}
    fig = px.bar(
        df,
        x="effective_points",
        y="permission",
        orientation="h",
        color="severity",
        color_discrete_map=color_map,
        text="contribution_percent",
        labels={"effective_points": "Effective Risk Points", "permission": "Permission", "severity": "Severity"},
    )
    fig.update_traces(texttemplate="%{text}%", textposition="outside")
    fig.update_layout(
        title="<b>Individual Permission Risk Contributions</b>",
        title_font=dict(color="#F8FAFC", size=14),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#F8FAFC"),
        xaxis=dict(gridcolor="#1E293B"),
        yaxis=dict(autorange="reversed"),
        height=max(220, len(details) * 38),
        margin=dict(l=10, r=25, t=38, b=15),
    )
    return fig


def show_assessment_card(result: Dict[str, Any], show_save_button: bool = True) -> None:
    """Render standardized assessment result with findings, recommendations, and save action."""
    score = result.get("score")
    risk_level = result.get("risk_level") or classify_risk(score)
    badge_class = f"badge-{str(risk_level).lower()}"
    canonical_cat = CATEGORY_MAP.get(result.get("category", "General"), result.get("category", "General"))
    score_txt = f"{score}/100" if score is not None else "Unassessed"

    st.markdown(html_block(f"""
    <div class="metric-card">
        <div style="display: flex; justify-content: space-between; align-items: center;">
            <h3 style="margin: 0; color: #F8FAFC;">{canonical_cat}</h3>
            <span class="badge {badge_class}">{risk_level} RISK</span>
        </div>
        <div style="margin-top: 10px; font-size: 2.1rem; font-weight: 800; color: #22D3EE;">
            {score_txt} <span style="font-size: 0.9rem; color: #94A3B8; font-weight: normal;">Safety Score (Higher = Safer)</span>
        </div>
    </div>
    """), unsafe_allow_html=True)

    c1, c2 = st.columns([1, 1])
    with c1:
        st.markdown("#### 🔍 Findings & Indicators")
        findings = result.get("findings", [])
        if findings:
            for f in findings:
                f_upper = f.upper()
                if "CRITICAL" in f_upper or "HIGH RISK" in f_upper or "ANOMALY" in f_upper or "DISABLED" in f_upper:
                    st.error(f)
                elif "MEDIUM" in f_upper or "WARNING" in f_upper or "REVIEW" in f_upper:
                    st.warning(f)
                else:
                    st.info(f)
        else:
            st.success("No risk factors flagged by current checks.")

    with c2:
        st.markdown("#### 💡 Prioritized Recommendations")
        recs = result.get("recommendations", [])
        if recs:
            for r in recs:
                st.info(r)
        else:
            st.success("Current settings align with security baseline.")

    if show_save_button:
        cat_key = f"save_{canonical_cat}_{score}"
        if st.button("💾 Save Assessment to Security History", key=cat_key):
            save_and_sync_assessment(
                category=canonical_cat,
                score=score if score is not None else 0,
                risk_level=risk_level,
                findings=result.get("findings", []),
                recommendations=result.get("recommendations", []),
                assessment_type=result.get("assessment_type", "SELF_REPORTED"),
                structured_findings=result.get("structured_findings"),
            )
            st.success("✅ Assessment saved to local SQLite database (`aegis.db`)!")


def render_assistant_widget(
    summary: Dict[str, Any],
    recommendations: List[Dict[str, Any]],
    unresolved_findings: List[Dict[str, Any]],
    key_prefix: str = "asst",
) -> None:
    """Render the interactive AEGIS Assistant separating actual posture vs general guidance."""
    if "assistant_messages" not in st.session_state:
        st.session_state.assistant_messages = [
            {
                "role": "assistant",
                "content": (
                    "Welcome to **AEGIS Assistant**. I distinguish your **Actual Assessment Information** "
                    "(observed from SQLite & active scans) from **General Cybersecurity Guidance**.\n\n"
                    "Ask me about concepts (*MFA*, *BitLocker*, *SHAP*, *<all_urls>*), your current scores, "
                    "risk classifications, or recommended actions."
                ),
                "mode": "LOCAL",
            }
        ]

    ai_cfg = get_ai_config()
    col_info, col_toggle = st.columns([3, 1])
    with col_info:
        st.caption(
            "Local-first cybersecurity intelligence assistant. Core explanations run 100% offline; "
            "external AI enhancement is optional via environment variables (`AEGIS_AI_API_KEY`)."
        )
    with col_toggle:
        if ai_cfg["api_configured"]:
            toggle_key = f"{key_prefix}_ext_ai"
            st.session_state.setdefault(toggle_key, False)
            use_ext = st.toggle(
                "Use External AI API",
                key=toggle_key,
                help=f"Using {ai_cfg['env_var_used']} ({ai_cfg['model']}).",
            )
        else:
            use_ext = False
            st.caption("🔒 Offline Mode (`AEGIS_AI_API_KEY` not set)")

    q_cols = st.columns(4)
    quick_prompts = [
        "Explain my current assessment results",
        "How do risk classifications work?",
        "What should I fix first?",
        "Explain MFA and Credential Stuffing",
    ]
    triggered_prompt = None
    for idx, (col, prompt_txt) in enumerate(zip(q_cols, quick_prompts)):
        if col.button(prompt_txt, key=f"{key_prefix}_qp_{idx}", width="stretch"):
            triggered_prompt = prompt_txt

    for msg in st.session_state.assistant_messages:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])
            if msg.get("note"):
                st.caption(msg["note"])

    user_query = st.chat_input(
        "Ask AEGIS Assistant about a finding, score, or security concept...",
        key=f"{key_prefix}_chat_input",
    )
    active_query = triggered_prompt or user_query

    if active_query:
        st.session_state.assistant_messages.append({"role": "user", "content": active_query})
        response = ask_security_assistant(
            query=active_query,
            summary=summary,
            recommendations=recommendations,
            unresolved_findings=unresolved_findings,
            use_external_ai=use_ext,
        )
        st.session_state.assistant_messages.append({
            "role": "assistant",
            "content": response["answer"],
            "mode": response["mode"],
            "note": response.get("note"),
        })
        st.rerun()