"""Page 10: Settings — Privacy, Scoring Rules, Optional AI API Status & DB Maintenance."""

import streamlit as st

from modules.assistant import get_ai_config
from modules.database import clear_assessment_history, get_database_stats
from modules.risk_engine import SCORE_DIRECTION_DOC


def render_settings_page() -> None:
    """Render application settings, privacy guarantees, AI API status, and DB maintenance."""
    st.markdown('<div class="section-title">⚙️ AEGIS Settings & Configuration</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="section-desc">Inspect local storage statistics, scoring conventions, '
        'optional environment-based AI API settings, and privacy invariants.</div>',
        unsafe_allow_html=True
    )

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("### 🔒 Privacy & Execution Guarantees")
        st.markdown("""
        - **100% Local Execution:** Assessments run locally on your Windows workstation.
        - **Read-Only Scanning:** Windows and browser manifest inspections never modify OS policies or extension files.
        - **Zero Password Collection:** Account Security evaluates structural practices only and never requests passwords.
        - **Transparent Unknowns:** Restricted system checks report `UNKNOWN` rather than fabricating `SECURE`.
        """)

        st.markdown("### 📐 Scoring Convention")
        st.info(SCORE_DIRECTION_DOC)

    with c2:
        st.markdown("### 🤖 Optional External AI Assistant API")
        ai_cfg = get_ai_config()
        st.write(f"**External API Configured:** `{'Yes' if ai_cfg['api_configured'] else 'No (Offline Mode Active)'}`")
        st.write(f"**Environment Variable Detected:** `{ai_cfg['env_var_used']}`")
        st.write(f"**Configured Model:** `{ai_cfg['model']}`")
        st.caption(
            "To enable optional external LLM responses in the AEGIS Assistant without storing keys "
            "in code or SQLite, set `AEGIS_AI_API_KEY` (or `OPENAI_API_KEY`) in your shell environment before launching Streamlit."
        )

        st.markdown("### 🗄️ Local SQLite Database (`aegis.db`)")
        stats = get_database_stats()
        s1, s2, s3 = st.columns(3)
        s1.metric("Assessments", stats["total_assessments"])
        s2.metric("Open Findings", stats["unresolved_findings"])
        s3.metric("DB Size (KB)", stats["db_size_kb"])
        st.caption(f"Database path: `{stats['db_path']}`")

    st.divider()
    with st.expander("⚠️ Database Maintenance — Clear Stored History"):
        st.caption("Permanently removes all saved assessments and tracked findings from `aegis.db`.")
        confirm_clear = st.checkbox("I understand this will delete all local assessment history.", key="confirm_db_clear")
        if st.button("🗑️ Clear All Assessment History", disabled=not confirm_clear):
            clear_assessment_history()
            st.session_state.latest_results = {}
            st.success("All assessment history and tracked findings cleared from `aegis.db`.")
            st.rerun()
