"""Page 7: Security History — Trends, Historical Comparison, and Unresolved Findings."""

import pandas as pd
import plotly.express as px
import streamlit as st

from modules.database import (
    compare_latest_with_previous,
    compare_two_assessments,
    get_assessment_records,
    get_findings,
    get_score_trends,
    update_finding_status
)


def render_security_history_page() -> None:
    """Render Security History with trend charts, posture comparison, and unresolved findings."""
    st.markdown('<div class="section-title">📈 Security History & Posture Comparison</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="section-desc">Track historical safety score trajectories, compare any two assessments '
        'to measure posture improvement or deterioration, and manage unresolved findings in <code>aegis.db</code>.</div>',
        unsafe_allow_html=True
    )

    records = get_assessment_records()
    trends = get_score_trends()
    all_findings = get_findings()
    unresolved = [f for f in all_findings if f["status"] == "UNRESOLVED"]

    if not records and not all_findings:
        st.info("No saved assessments found in `aegis.db`. Run any module and save an assessment to start tracking trends.")
        return

    tab_trends, tab_compare, tab_findings, tab_audit = st.tabs([
        "📈 Score Trends",
        "⚖️ Security Comparison",
        "🚨 Unresolved Findings",
        "📜 Full Audit Log"
    ])

    with tab_trends:
        if records:
            df = pd.DataFrame(records)
            k1, k2, k3, k4 = st.columns(4)
            k1.metric("Total Saved Assessments", len(df))
            k2.metric("Average Safety Score", f"{round(df['score'].mean(), 1)}/100")
            k3.metric("Pillars Tracked", df["category"].nunique())
            k4.metric("Open Findings", len(unresolved))

            df_trend = pd.DataFrame(trends)
            df_trend["Run Label"] = df_trend.apply(
                lambda r: f"#{r['id']} ({r['created_at']})", axis=1
            )
            fig_line = px.line(
                df_trend,
                x="Run Label",
                y="score",
                color="category",
                markers=True,
                title="<b>Safety Score Trend Across Assessments</b>",
                labels={"score": "Safety Score (0-100)", "category": "Security Pillar"}
            )
            fig_line.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#F8FAFC"),
                yaxis=dict(range=[0, 105], gridcolor="#1E293B"),
                xaxis=dict(gridcolor="#1E293B"),
                height=340
            )
            st.plotly_chart(fig_line, width="stretch")

    with tab_compare:
        st.markdown("#### Latest vs. Previous Score per Pillar")
        categories = sorted({r["category"] for r in records}) if records else []
        if categories:
            cols = st.columns(min(4, len(categories)))
            for idx, cat in enumerate(categories):
                cmp_data = compare_latest_with_previous(cat)
                if cmp_data:
                    latest = cmp_data["latest"]
                    delta = cmp_data["delta"]
                    delta_str = f"{delta:+d} vs prior" if delta is not None else "Baseline (1st run)"
                    with cols[idx % len(cols)]:
                        st.metric(
                            label=cat,
                            value=f"{latest['score']}/100 ({latest['risk_level']})",
                            delta=delta_str
                        )

        st.divider()
        st.markdown("#### 🔍 Side-by-Side Assessment Comparison")
        if len(records) < 2:
            st.info("Save at least two historical assessments to run a side-by-side comparison.")
        else:
            options = {
                f"#{r['id']} • {r['category']} — {r['score']}/100 ({r['risk_level']}) on {r['created_at']}": r["id"]
                for r in records
            }
            opt_labels = list(options.keys())
            s1, s2 = st.columns(2)
            with s1:
                base_label = st.selectbox("Baseline (Earlier) Assessment", opt_labels, index=min(1, len(opt_labels) - 1))
            with s2:
                target_label = st.selectbox("Target (Newer) Assessment", opt_labels, index=0)

            cmp_pair = compare_two_assessments(options[base_label], options[target_label])
            if cmp_pair:
                verdict = cmp_pair["verdict"]
                delta_val = cmp_pair["score_delta"]
                verdict_badge = f"badge-{verdict.lower()}"
                st.markdown(f"""
                <div class="metric-card">
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <h4 style="margin:0;">Posture Comparison Verdict</h4>
                        <span class="badge {verdict_badge}">{verdict} ({delta_val:+d} pts)</span>
                    </div>
                    <div class="metric-sub" style="margin-top:8px;">
                        Baseline #{cmp_pair['baseline']['id']} ({cmp_pair['baseline']['score']}/100, {cmp_pair['baseline']['risk_level']})
                        → Target #{cmp_pair['target']['id']} ({cmp_pair['target']['score']}/100, {cmp_pair['target']['risk_level']})
                    </div>
                </div>
                """, unsafe_allow_html=True)

    with tab_findings:
        st.markdown("#### 🚨 Tracked Security Findings")
        status_filter = st.radio(
            "Filter Findings",
            ["UNRESOLVED", "RESOLVED", "ALL"],
            horizontal=True
        )
        filtered = (
            all_findings if status_filter == "ALL"
            else [f for f in all_findings if f["status"] == status_filter]
        )

        if not filtered:
            st.success(f"No {status_filter.lower()} findings in tracker.")
        else:
            for item in filtered:
                sev = item["severity"].lower()
                badge_cls = f"badge-{sev}" if sev in ("high", "medium", "low") else "badge-high"
                st_badge = "badge-low" if item["status"] == "RESOLVED" else "badge-warning"
                c_txt, c_btn = st.columns([4, 1])
                with c_txt:
                    st.markdown(f"""
                    <div class="rec-card {'low' if item['status'] == 'RESOLVED' else 'high'}">
                        <div style="display:flex; gap:8px; align-items:center; margin-bottom:6px;">
                            <span class="badge {badge_cls}">{item['severity']}</span>
                            <span class="badge {st_badge}">{item['status']}</span>
                            <span style="color:#94A3B8; font-size:0.82rem;">{item['category']} • {item['created_at']}</span>
                        </div>
                        <div style="font-weight:600; color:#F8FAFC;">{item['title']}</div>
                        <div style="color:#94A3B8; font-size:0.84rem; margin-top:4px;">{item.get('recommendation') or ''}</div>
                    </div>
                    """, unsafe_allow_html=True)
                with c_btn:
                    if item["status"] == "UNRESOLVED":
                        if st.button("✅ Mark Resolved", key=f"resolve_{item['id']}"):
                            update_finding_status(item["id"], "RESOLVED")
                            st.rerun()
                    else:
                        if st.button("↩️ Reopen", key=f"reopen_{item['id']}"):
                            update_finding_status(item["id"], "UNRESOLVED")
                            st.rerun()

    with tab_audit:
        if records:
            df_audit = pd.DataFrame(records)[
                ["id", "category", "score", "risk_level", "assessment_type", "created_at"]
            ]
            df_audit.columns = ["ID", "Category", "Score", "Risk Level", "Source Type", "Timestamp"]
            st.dataframe(df_audit, width="stretch", hide_index=True)

            st.markdown("#### 🔍 Detailed Record Inspector")
            for r in records[:25]:
                with st.expander(f"#{r['id']} • {r['category']} — {r['score']}/100 ({r['risk_level']}) on {r['created_at']}"):
                    st.write(f"**Source Type:** `{r['assessment_type']}`")
                    st.write(f"**Findings:** {r['findings']}")
                    st.write(f"**Recommendations:** {r['recommendations']}")
