"""Page 4: Extension Scanner — Local Browser Manifests, JSON Upload & Manual Review."""

import streamlit as st

from modules.assessments import assess_extensions
from modules.extension_scanner import (
    analyze_manifest_json,
    detect_available_browsers,
    get_sample_extensions,
    scan_edge_extensions
)
from modules.risk_engine import classify_risk
from modules.ui_components import save_and_sync_assessment, show_assessment_card


def _render_extension_cards(exts: list) -> None:
    """Render standardized expandable cards for evaluated extensions."""
    for ext in exts:
        badge_class = f"badge-{ext['risk_level'].lower()}"
        status_badge = "badge-low" if ext.get("status") == "ENABLED" else "badge-unknown"
        with st.expander(f"{ext['name']} (v{ext['version']}) — {ext['risk_level']} RISK ({ext['safety_score']}/100)"):
            st.markdown(f"""
            <div style="display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 10px;">
                <span class="badge {status_badge}">STATUS: {ext.get('status', 'UNKNOWN')}</span>
                <span class="badge {badge_class}">RISK: {ext['risk_level']}</span>
                <span class="badge badge-unknown">MANIFEST V{ext.get('manifest_version', '?')}</span>
            </div>
            """, unsafe_allow_html=True)

            st.write(f"**Safety Score:** `{ext['safety_score']}/100` (Risk Points: `{ext['risk_points']}`)")
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("##### Declared API Permissions")
                st.write(ext.get("permissions") or "None declared")
                st.markdown("##### Host / Domain Access")
                st.write(ext.get("host_permissions") or "None (No host access)")
            with c2:
                st.markdown("##### Risk Explanations")
                for exp in ext.get("explanations", []):
                    st.markdown(f"• **`{exp['permission']}`** [{exp['severity']}]: {exp['simple_explanation']}")
                if not ext.get("explanations"):
                    st.success("No sensitive permissions or broad host scopes declared.")
                st.markdown("##### Guidance")
                for r in ext.get("recommendations", []):
                    st.info(r)


def render_extension_scanner_page() -> None:
    """Render Extension Scanner with honest local browser profile detection and manual inspection."""
    st.markdown('<div class="section-title">🌐 Extension Security Scanner</div>', unsafe_allow_html=True)
    st.markdown(
        '<div class="section-desc">Inspect declared browser extension permissions, host scopes (such as '
        '<code>&lt;all_urls&gt;</code>), and Manifest V2/V3 manifests without labeling legitimate tools as malicious.</div>',
        unsafe_allow_html=True
    )

    tab_scan, tab_json, tab_samples, tab_manual = st.tabs([
        "🔍 Local Chromium Profile Scanner",
        "📄 Inspect manifest.json",
        "🧪 Benchmark Samples",
        "📝 Manual Permission Review"
    ])

    with tab_scan:
        st.caption(
            "AEGIS only scans local Chromium-based browser profiles (Microsoft Edge, Google Chrome, Brave) "
            "whose local User Data directories exist and are readable. Non-Chromium browsers (e.g., Firefox) "
            "are not automatically scanned—use the 'Inspect manifest.json' tab for those."
        )

        browsers = detect_available_browsers()
        if not browsers:
            st.warning(
                "No readable local Chromium browser profile directories were detected on this system/session. "
                "You can inspect an extension's `manifest.json` directly or evaluate the benchmark samples."
            )
        else:
            browser_names = [b["browser"] for b in browsers]
            selected_browser_name = st.selectbox("Detected Local Browser", browser_names)
            browser_obj = next(b for b in browsers if b["browser"] == selected_browser_name)
            profiles = browser_obj["profiles"]
            profile_map = {p["name"]: p["path"] for p in profiles}
            selected_profile = st.selectbox("Select Profile", list(profile_map.keys()))
            target_path = profile_map[selected_profile]

            if st.button("⚡ Scan Installed Extensions", type="primary", key="btn_ext_scan"):
                with st.spinner(f"Reading {selected_browser_name} ({selected_profile}) manifests..."):
                    scan_data = scan_edge_extensions(target_path)
                    scan_data["browser_name"] = selected_browser_name
                    st.session_state.edge_scan_data = scan_data

        scan_data = st.session_state.get("edge_scan_data")
        if scan_data:
            if scan_data.get("error"):
                st.warning(f"⚠️ {scan_data['error']}")
            elif not scan_data.get("extensions"):
                st.info("No installed extensions were found in the selected profile.")
            else:
                exts = scan_data["extensions"]
                avg_score = round(sum(e["safety_score"] for e in exts) / len(exts))
                high_risk_count = sum(1 for e in exts if e["risk_level"] == "HIGH")
                enabled_count = sum(1 for e in exts if e.get("status") == "ENABLED")

                m1, m2, m3, m4 = st.columns(4)
                m1.metric("Extensions Found", len(exts))
                m2.metric("Enabled", enabled_count)
                m3.metric("Average Safety Score", f"{avg_score}/100")
                m4.metric("High-Privilege Extensions", high_risk_count)

                st.divider()
                _render_extension_cards(exts)

                if st.button("💾 Save Extension Scan to History", key="save_ext_scan"):
                    structured = [
                        {
                            "severity": e["risk_level"],
                            "title": f"Extension '{e['name']}': {', '.join(e.get('findings', [])[:2]) or 'High permissions'}",
                            "recommendation": (e.get("recommendations") or ["Review site access settings."])[0],
                            "is_issue": e["risk_level"] in ("HIGH", "MEDIUM")
                        }
                        for e in exts
                    ]
                    save_and_sync_assessment(
                        category="Browser Extensions",
                        score=avg_score,
                        risk_level=classify_risk(avg_score),
                        findings=[
                            f"Scanned {len(exts)} extensions in {scan_data.get('browser_name', 'Browser')}: "
                            f"{high_risk_count} high-privilege extension(s)."
                        ],
                        recommendations=[
                            "Review extensions requesting <all_urls> and restrict site access to 'On click' where possible."
                        ],
                        assessment_type="CONFIRMED_OBSERVATION",
                        structured_findings=structured
                    )
                    st.success("✅ Extension scan saved to `aegis.db`!")

    with tab_json:
        st.markdown("#### Upload or Paste Extension `manifest.json`")
        uploaded = st.file_uploader("Upload manifest.json", type=["json"])
        default_sample = '{\n  "name": "Sample Helper",\n  "version": "1.0.0",\n  "manifest_version": 3,\n  "permissions": ["tabs", "storage"],\n  "host_permissions": ["<all_urls>"]\n}'
        raw_text = uploaded.read().decode("utf-8", errors="ignore") if uploaded else st.text_area(
            "Or paste manifest.json contents",
            value=default_sample,
            height=180
        )
        if st.button("🔍 Analyze Manifest JSON", key="btn_manifest_json"):
            res = analyze_manifest_json(raw_text)
            if res.get("error"):
                st.error(res["error"])
            else:
                _render_extension_cards([res])

    with tab_samples:
        st.markdown("#### Curated Benchmark Extension Manifests")
        st.caption("Illustrates Manifest V2/V3 permission patterns across ad blockers, password managers, and utilities.")
        _render_extension_cards(get_sample_extensions())

    with tab_manual:
        st.markdown("#### Manual Extension Permission Review")
        manual_name = st.text_input("Extension Name", value="My Browser Extension", key="manual_ext_name")
        manual_perms = st.multiselect(
            "Select Permissions Requested by Extension",
            [
                "Read browsing history",
                "Read and change all website data",
                "Manage downloads",
                "Access clipboard",
                "Inspect network traffic / block requests",
                "Communicate with native desktop apps"
            ],
            key="manual_ext_perms"
        )
        verified = st.checkbox("Extension is from a verified developer in the official browser store", value=True)

        if st.button("🚀 Evaluate Manual Extension", key="btn_eval_manual_ext"):
            res = assess_extensions(manual_perms, verified, manual_name)
            st.session_state["ext_manual_res"] = res

        if "ext_manual_res" in st.session_state:
            show_assessment_card(st.session_state["ext_manual_res"], show_save_button=True)
