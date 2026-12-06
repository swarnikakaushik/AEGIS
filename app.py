"""AEGIS — Personal Digital Safety Intelligence.

Modular Streamlit platform orchestrating 10 cybersecurity workspaces:
1. Overview
2. PermissionGuard
3. Account Security
4. Extension Scanner
5. Device Security
6. Risk Intelligence
7. Security History
8. Reports
9. AEGIS Assistant
10. Settings
"""

from typing import Callable, Dict

import streamlit as st

from modules.database import initialize_database
from modules.pages.account_security import render_account_security_page
from modules.pages.assistant_page import render_assistant_page
from modules.pages.dashboard import render_dashboard_page
from modules.pages.device_security import render_device_security_page
from modules.pages.extension_scanner_page import render_extension_scanner_page
from modules.pages.permission_guard import render_permission_guard_page
from modules.pages.risk_intelligence import render_risk_intelligence_page
from modules.pages.security_history import render_security_history_page
from modules.pages.security_reports import render_security_reports_page
from modules.pages.settings_page import render_settings_page
from modules.ui_components import (
    AEGIS_SIDEBAR_SVG,
    get_merged_posture,
    html_block,
    inject_custom_css,
    render_top_banner
)

st.set_page_config(
    page_title="AEGIS | Personal Digital Safety Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Initialize SQLite schema & session state
initialize_database()
if "latest_results" not in st.session_state:
    st.session_state.latest_results = {}
if "edge_scan_data" not in st.session_state:
    st.session_state.edge_scan_data = None
if "windows_scan_data" not in st.session_state:
    st.session_state.windows_scan_data = None
if "active_nav" not in st.session_state:
    st.session_state.active_nav = "Overview"

# Apply enterprise SOC theme
inject_custom_css()

# Navigation Registry (exact 10 requested sections)
NAVIGATION: Dict[str, Dict[str, object]] = {
    "Overview": {"label": "📊 Overview", "renderer": render_dashboard_page},
    "PermissionGuard": {"label": "🔐 PermissionGuard", "renderer": render_permission_guard_page},
    "Account Security": {"label": "🔑 Account Security", "renderer": render_account_security_page},
    "Extension Scanner": {"label": "🌐 Extension Scanner", "renderer": render_extension_scanner_page},
    "Device Security": {"label": "💻 Device Security", "renderer": render_device_security_page},
    "Risk Intelligence": {"label": "🧠 Risk Intelligence", "renderer": render_risk_intelligence_page},
    "Security History": {"label": "📈 Security History", "renderer": render_security_history_page},
    "Reports": {"label": "📄 Reports", "renderer": render_security_reports_page},
    "AEGIS Assistant": {"label": "💬 AEGIS Assistant", "renderer": render_assistant_page},
    "Settings": {"label": "⚙️ Settings", "renderer": render_settings_page},
}

# Sidebar Branding & Collapsible Navigation
st.sidebar.markdown(
    html_block(f"""
    <div style="display:flex; align-items:center; gap:10px; padding:4px 0 10px 0;">
        {AEGIS_SIDEBAR_SVG}
        <div>
            <div style="font-size:1.15rem; font-weight:800; letter-spacing:0.08em; color:#F8FAFC;">AEGIS</div>
            <div style="font-size:0.74rem; color:#38BDF8;">Personal Digital Safety Intelligence</div>
        </div>
    </div>
    """),
    unsafe_allow_html=True,
)
# Apply a pending navigation request before the sidebar radio is created
if "_pending_nav" in st.session_state:
    st.session_state.active_nav = st.session_state.pop("_pending_nav")

nav_keys = list(NAVIGATION.keys())
if st.session_state.active_nav not in nav_keys:
    st.session_state.active_nav = "Overview"

selected_key = st.sidebar.radio(
    "Navigation",
    nav_keys,
    key="active_nav",
    format_func=lambda k: str(NAVIGATION[k]["label"]),
    label_visibility="collapsed"
)

st.sidebar.divider()
st.sidebar.markdown("#### 🔒 Security & Privacy Invariants")
st.sidebar.caption(
    "• 100% Local-first execution\n"
    "• Read-only OS & browser checks\n"
    "• Zero password collection\n"
    "• Unknown checks never marked secure"
)
st.sidebar.caption("AEGIS • Personal Digital Safety Intelligence")

# Render top header with live posture summary & quick nav
summary, _, _ = get_merged_posture()
render_top_banner(summary)

# Render active workspace
renderer: Callable[[], None] = NAVIGATION[selected_key]["renderer"]  # type: ignore[assignment]
renderer()

st.divider()
st.caption("AEGIS • Personal Digital Safety Intelligence • Local-First Cybersecurity Platform")
