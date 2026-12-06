"""Page 9: AEGIS Assistant — Dedicated Interactive Cybersecurity Guidance & Posture Explainer."""

import streamlit as st

from modules.ui_components import get_merged_posture, render_assistant_widget


def render_assistant_page() -> None:
    """Render the dedicated AEGIS Assistant workspace."""
    st.markdown('<div class="section-title">💬 AEGIS Security Assistant</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="section-desc">Interactive digital safety assistant explaining cybersecurity concepts, '
        'permission risks, assessment results, risk tiers, and prioritized recommendations.</div>',
        unsafe_allow_html=True
    )

    st.markdown("""
    <div class="privacy-notice">
        <b>🔎 Transparency Guarantee:</b> Every AEGIS Assistant response explicitly separates
        <b>Actual Assessment Information</b> (verified from your saved SQLite records and active session)
        from <b>General Guidance &amp; Cybersecurity Explanations</b>. Works 100% offline; optional AI API uses environment variables only.
    </div>
    """, unsafe_allow_html=True)

    summary, recommendations, unresolved = get_merged_posture()
    render_assistant_widget(summary, recommendations, unresolved, key_prefix="dedicated_asst")
