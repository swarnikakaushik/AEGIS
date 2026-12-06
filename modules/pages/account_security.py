"""Page 3: Account Security & Credential Hygiene Checklist."""

import streamlit as st

from modules.assessments import assess_account_security
from modules.ui_components import show_assessment_card


def render_account_security_page() -> None:
    """Render Account Security self-check without ever collecting actual passwords."""
    st.markdown('<div class="section-title">🔑 Account Security & Credential Hygiene</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="section-desc">Assess password uniqueness, multi-factor authentication (MFA), '
        'recovery channels, and password vault practices.</div>',
        unsafe_allow_html=True
    )

    st.markdown("""
    <div class="privacy-notice">
        <b>🔒 Zero-Knowledge Privacy Guarantee:</b> AEGIS never asks for, reads, transmits, or stores
        actual passwords, PINs, or account usernames. All checks operate strictly on boolean posture practices.
    </div>
    """, unsafe_allow_html=True)

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### 🛡️ Authentication & Password Hygiene")
        reused = st.checkbox(
            "⚠️ I reuse the same or similar passwords across multiple online accounts",
            help="Password reuse exposes multiple accounts to automated credential-stuffing attacks after a single breach."
        )
        mfa = st.checkbox(
            "🛡️ I have enabled Multi-Factor Authentication (MFA) on primary accounts",
            value=True,
            help="Authenticator apps (TOTP) or hardware security keys on email, banking, and cloud accounts."
        )
        passphrases = st.checkbox(
            "📝 I use long multi-word passphrases (16+ characters) for master/primary logins",
            value=False
        )

    with c2:
        st.markdown("#### 🔐 Vault & Recovery Readiness")
        manager = st.checkbox(
            "🔐 I use a dedicated password manager (e.g., Bitwarden, 1Password, KeePass)",
            value=True,
            help="Generates and encrypts unique passwords so you never need to memorize or reuse credentials."
        )
        recovery = st.checkbox(
            "📱 My account recovery details (phone, backup email, MFA recovery codes) are verified",
            value=True,
            help="Prevents permanent lockout and reduces SIM-swap or stale-email takeover risk."
        )

    with st.expander("📘 Account Security Best Practices Reference", expanded=False):
        st.markdown("""
        1. **Email First:** Your primary email controls password resets for most other services — protect it with app-based MFA or a hardware key.
        2. **Avoid SMS-Only 2FA:** Where available, choose an authenticator app or passkey over SMS codes to prevent SIM-swap interception.
        3. **Offline Recovery Codes:** Store printed or encrypted MFA backup codes separately from your primary device.
        """)

    if st.button("🚀 Assess Account Security", type="primary"):
        res = assess_account_security(
            reused_password=reused,
            mfa_enabled=mfa,
            recovery_updated=recovery,
            password_manager=manager,
            uses_passphrases=passphrases
        )
        st.session_state["acct_last_eval"] = res
        st.session_state.latest_results["Account Security"] = {
            "category": "Account Security",
            "score": res["score"],
            "risk_level": res["risk_level"],
            "findings": res["findings"],
            "recommendations": res["recommendations"],
            "assessment_type": "SELF_REPORTED"
        }

    if "acct_last_eval" in st.session_state:
        res = st.session_state["acct_last_eval"]
        st.divider()
        check_cols = st.columns(len(res["checks"]))
        for col, chk in zip(check_cols, res["checks"]):
            badge = f"badge-{chk['status'].lower()}" if chk["status"] in ("PASS", "FAIL") else "badge-unknown"
            with col:
                st.markdown(f"""
                <div class="metric-card">
                    <h4>{chk['control']}</h4>
                    <span class="badge {badge}">{chk['status']}</span>
                </div>
                """, unsafe_allow_html=True)

        show_assessment_card(res, show_save_button=True)
