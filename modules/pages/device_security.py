"""Page 5: Device Security — Read-Only Windows Scanner & Cross-Platform Checklist."""

import streamlit as st

from modules.assessments import assess_device_security
from modules.ui_components import save_and_sync_assessment, show_assessment_card
from modules.windows_scanner import run_windows_scan, summarize_scan


def render_device_security_page() -> None:
    """Render Device Security automated Windows inspection and manual checklist."""
    st.markdown('<div class="section-title">💻 Device Security Scanner</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="section-desc">Read-only inspection of Windows Defender / endpoint AV, Windows Firewall, '
        'BitLocker/device encryption, Windows Updates, and screen lock. Unknown checks are never reported as secure.</div>',
        unsafe_allow_html=True
    )

    tab_auto, tab_manual = st.tabs([
        "⚡ Automated Windows Scan",
        "📝 Manual Device Checklist"
    ])

    with tab_auto:
        st.markdown("""
        <div class="privacy-notice">
            <b>🛡️ Non-Destructive Read-Only Execution:</b> AEGIS executes read-only PowerShell/CIM queries without
            requesting elevation and never modifies Windows Defender, Firewall, or Registry settings.
        </div>
        """, unsafe_allow_html=True)

        if st.button("🚀 Run Windows Security Scan", type="primary"):
            with st.spinner("Querying Windows security providers..."):
                raw_results = run_windows_scan()
                summary = summarize_scan(raw_results)
                st.session_state.windows_scan_data = {
                    "results": raw_results,
                    "summary": summary
                }

        win_data = st.session_state.get("windows_scan_data")
        if win_data:
            summary = win_data["summary"]
            raw = win_data["results"]

            st.divider()
            k1, k2, k3, k4 = st.columns(4)
            k1.metric("Secure Controls", summary["secure"])
            k2.metric("Warnings", summary["warnings"])
            k3.metric("Unknown / Restricted", summary["unknown"])
            k4.metric(
                "Verified Check Score",
                f"{summary['score']}/100" if summary["score"] is not None else "Unrated",
                delta=f"{summary['confidence_percent']}% Confidence"
            )

            st.caption(
                f"ℹ️ Verified {summary['verified_checks']} of {summary['total_checks']} controls "
                f"(Timestamp: {summary['timestamp']}). Restricted checks remain marked UNKNOWN."
            )

            st.divider()

            for name, check in raw.items():
                status = check.get("status", "UNKNOWN")
                if status == "SECURE":
                    badge_class = "badge-low"
                elif status == "WARNING":
                    badge_class = "badge-high"
                else:
                    badge_class = "badge-unknown"

                with st.expander(f"{name} — {status}", expanded=(status == "WARNING")):
                    st.markdown(f'<span class="badge {badge_class}">{status}</span>', unsafe_allow_html=True)
                    st.write(f"**Details:** {check.get('details')}")

                    if "recommendation" in check:
                        st.info(f"💡 **Recommendation:** {check['recommendation']}")
                    if "signature_last_updated" in check:
                        st.caption(f"Signatures last updated: {check['signature_last_updated']}")
                    if "technical_details" in check:
                        st.markdown("**Diagnostic Log:**")
                        st.code(check["technical_details"], language="text")

            if summary["score"] is not None:
                if st.button("💾 Save Windows Scan to History", key="save_win_scan"):
                    save_and_sync_assessment(
                        category="Device / Windows Security",
                        score=summary["score"],
                        risk_level=summary["risk_level"],
                        findings=summary["findings"] or ["All verified Windows security controls reported SECURE."],
                        recommendations=summary["recommendations"] or ["Maintain automated Windows Update and Defender checks."],
                        assessment_type="CONFIRMED_OBSERVATION",
                        structured_findings=summary.get("structured_findings")
                    )
                    st.success("✅ Windows scan saved to `aegis.db`!")
            else:
                st.warning(
                    "All 5 checks returned UNKNOWN in this execution context, so no numeric score was fabricated. "
                    "Use the Manual Device Checklist tab if running in a restricted environment."
                )

    with tab_manual:
        st.markdown("#### Manual Device Security Self-Check")
        c1, c2 = st.columns(2)
        with c1:
            u_updates = st.checkbox("Operating System security updates are installed promptly", value=True)
            u_firewall = st.checkbox("Host firewall is active across all network profiles", value=True)
            u_av = st.checkbox("Real-time antivirus / endpoint protection is active", value=True)
        with c2:
            u_lock = st.checkbox("Screen lock with password/biometrics engages automatically", value=True)
            u_enc = st.checkbox("Full device storage encryption (BitLocker / FileVault) is active", value=True)

        if st.button("🚀 Assess Manual Device Settings", key="btn_manual_dev_check"):
            res = assess_device_security(
                updates=u_updates,
                firewall=u_firewall,
                antivirus=u_av,
                screen_lock=u_lock,
                encryption=u_enc
            )
            st.session_state["dev_manual_res"] = res

        if "dev_manual_res" in st.session_state:
            show_assessment_card(st.session_state["dev_manual_res"], show_save_button=True)
