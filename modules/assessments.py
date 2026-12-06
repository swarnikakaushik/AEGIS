"""Security assessment evaluation rules for AEGIS.

Implements transparent, deterministic rule-based evaluations for:
- PermissionGuard (App Permissions evaluated contextually against stated purpose)
- Account Security (password hygiene, MFA, recovery, vault adoption; zero password storage)
- Extension Security (manual browser extension permission review)
- Device Security (manual cross-platform checklist)

Scoring Convention:
- `risk_points` (0-100): Higher means greater risk exposure.
- `score` / Safety Score (0-100): `100 - bounded(risk_points)` — HIGHER means BETTER security.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

# Sensitive permissions with inherent risk weights, risk tiers, and why-sensitive explanations
SENSITIVE_PERMISSIONS: Dict[str, Dict[str, Any]] = {
    "Accessibility": {
        "points": 30,
        "severity": "CRITICAL",
        "risk_category": "System Control & Input Observation",
        "description": "Can observe screen content across apps, intercept keystrokes, and automate UI interactions.",
        "why_sensitive": (
            "Accessibility services are legitimately built for screen readers and assistive tools, "
            "but if abused or over-granted, they can capture sensitive text, credentials, and one-time codes."
        )
    },
    "SMS": {
        "points": 25,
        "severity": "HIGH",
        "risk_category": "Communication & Authentication",
        "description": "Can read or receive SMS text messages, including two-factor authentication (2FA) codes.",
        "why_sensitive": (
            "SMS access can expose private conversations and SMS-based verification codes unless the app "
            "is your primary messaging handler or OTP autofill tool."
        )
    },
    "Call Logs": {
        "points": 25,
        "severity": "HIGH",
        "risk_category": "Communication Metadata",
        "description": "Can inspect complete history of incoming, outgoing, and missed phone calls.",
        "why_sensitive": (
            "Call logs reveal social graphs, business contacts, and behavioral schedules; only dialer, "
            "caller-ID, or VoIP apps typically need this permission."
        )
    },
    "Camera": {
        "points": 25,
        "severity": "HIGH",
        "risk_category": "Sensor & Visual Capture",
        "description": "Can capture photos and record video while active.",
        "why_sensitive": (
            "Essential for photography, video calls, and QR/document scanning, but unjustified camera "
            "requests in unrelated utilities expand privacy exposure."
        )
    },
    "Microphone": {
        "points": 25,
        "severity": "HIGH",
        "risk_category": "Sensor & Audio Capture",
        "description": "Can record ambient audio, voice notes, and calls.",
        "why_sensitive": (
            "Microphone access is expected for voice recorders, calls, and video apps, yet poses "
            "eavesdropping risk if granted to unrelated background utilities."
        )
    },
    "Location": {
        "points": 20,
        "severity": "MEDIUM",
        "risk_category": "Physical Tracking",
        "description": "Can determine approximate or precise GPS coordinates.",
        "why_sensitive": (
            "Needed for maps, ride-sharing, and local weather, but continuous location access reveals "
            "home, workplace, and daily movement patterns."
        )
    },
    "Contacts": {
        "points": 20,
        "severity": "MEDIUM",
        "risk_category": "Personal & Social Data",
        "description": "Can read address book names, phone numbers, and email addresses.",
        "why_sensitive": (
            "Messaging and dialer apps need contacts to connect users, whereas unrelated apps could "
            "harvest third-party contact details."
        )
    },
    "Files": {
        "points": 15,
        "severity": "LOW",
        "risk_category": "Local Storage",
        "description": "Can read or modify documents, photos, and downloads on storage.",
        "why_sensitive": (
            "Many apps legitimately save exports or media, though broad storage access can expose "
            "saved documents or downloaded files."
        )
    }
}

# Purpose keyword mapping to expected / legitimate permissions
PURPOSE_EXPECTATIONS: Dict[str, List[str]] = {
    "navigation": ["Location"],
    "maps": ["Location"],
    "gps": ["Location"],
    "camera": ["Camera", "Files", "Microphone"],
    "photo": ["Camera", "Files"],
    "video": ["Camera", "Microphone", "Files"],
    "document": ["Camera", "Files"],
    "scanner": ["Camera", "Files"],
    "messaging": ["Camera", "Microphone", "Contacts", "Files", "SMS"],
    "chat": ["Camera", "Microphone", "Contacts", "Files"],
    "social": ["Camera", "Microphone", "Contacts", "Files", "Location"],
    "calling": ["Microphone", "Contacts", "Call Logs"],
    "voip": ["Microphone", "Contacts", "Call Logs"],
    "audio": ["Microphone", "Files"],
    "music": ["Files"],
    "fitness": ["Location"],
    "health": ["Location"],
    "calculator": [],
    "flashlight": [],
    "clock": [],
    "calendar": ["Contacts"],
    "finance": ["Camera", "Files"],
    "banking": ["Camera", "Files"],
    "utility": [],
    "tool": []
}


def calculate_score(risk_points: float) -> int:
    """Convert accumulated risk points (0-100) into a Safety Score (100-0)."""
    bounded = min(max(risk_points, 0.0), 100.0)
    return round(100.0 - bounded)


def get_risk_level(score: int) -> str:
    """Classify Safety Score into standard AEGIS risk tiers."""
    if score < 50:
        return "HIGH"
    elif score < 75:
        return "MEDIUM"
    return "LOW"


def evaluate_permission_purpose_alignment(
    permission: str,
    purpose: str
) -> Tuple[bool, str, int]:
    """Check if a requested permission aligns with the stated application purpose.

    Note: A sensitive permission is not automatically malicious; justified permissions
    receive reduced risk points reflecting residual exposure rather than anomaly penalty.

    Returns:
        (is_justified, explanation, adjusted_risk_points)
    """
    purpose_lower = purpose.lower().strip() if purpose else ""
    info = SENSITIVE_PERMISSIONS.get(permission, {"points": 5, "severity": "LOW", "description": ""})
    base_points = info["points"]

    if not purpose_lower:
        return False, "No application purpose was provided to evaluate necessity.", base_points

    matched_purposes = [
        kw for kw in PURPOSE_EXPECTATIONS if re.search(r"\b" + re.escape(kw) + r"\b", purpose_lower)
    ]

    if matched_purposes:
        allowed_permissions = set()
        for kw in matched_purposes:
            allowed_permissions.update(PURPOSE_EXPECTATIONS[kw])

        if permission in allowed_permissions:
            adjusted_points = max(1, round(base_points * 0.4))
            return (
                True,
                f"Justified: Permission aligns with stated '{', '.join(matched_purposes)}' functionality (residual exposure only).",
                adjusted_points
            )
        else:
            penalty = round(base_points * 1.2)
            return (
                False,
                f"Purpose Anomaly: '{permission}' is typically unnecessary for a '{', '.join(matched_purposes)}' application.",
                penalty
            )

    return False, "Custom/General purpose: Verify whether specific features require this permission.", base_points


def _contextual_permission_recommendation(permission: str, severity: str, is_justified: bool, purpose: str) -> str:
    """Generate a tailored, practical recommendation for a given permission."""
    purpose_label = purpose.strip() or "this"
    if is_justified:
        return (
            f"Priority LOW: '{permission}' aligns with {purpose_label} functionality — "
            "prefer 'Only while using the app' or one-time prompts where your OS supports them."
        )
    if severity in ("CRITICAL", "HIGH"):
        return (
            f"Priority HIGH: Deny or revoke '{permission}' in OS Settings unless an explicit "
            f"feature requires it; '{purpose_label}' apps rarely justify persistent {permission} access."
        )
    return (
        f"Priority MEDIUM: Review '{permission}' in your device permission manager and restrict "
        "to 'Allow only while using the app' or deny if unused."
    )


def assess_permissions(
    permissions: List[str],
    app_purpose: str = "",
    app_name: str = "Application"
) -> Dict[str, Any]:
    """Analyse application permissions against stated purpose and calculate risk contributions."""
    findings: List[str] = []
    recommendations: List[str] = []
    detailed_evaluations: List[Dict[str, Any]] = []
    structured_findings: List[Dict[str, Any]] = []
    risk_points = 0

    if not permissions:
        return {
            "category": "App Permissions",
            "app_name": app_name,
            "app_purpose": app_purpose,
            "score": 100,
            "risk_level": "LOW",
            "findings": ["No permissions requested or reported."],
            "recommendations": ["No sensitive permissions were declared."],
            "details": [],
            "structured_findings": [],
            "risk_points": 0,
            "assessment_type": "SELF_REPORTED"
        }

    for permission in permissions:
        info = SENSITIVE_PERMISSIONS.get(permission, {
            "points": 5,
            "severity": "LOW",
            "risk_category": "Standard Capability",
            "description": "Standard application permission.",
            "why_sensitive": "Standard capability with limited privacy impact on its own."
        })
        is_justified, rationale, effective_points = evaluate_permission_purpose_alignment(
            permission, app_purpose
        )
        risk_points += effective_points

        status_tag = "[JUSTIFIED]" if is_justified else "[ANOMALY / REVIEW]"
        finding_text = (
            f"{status_tag} {permission} ({info['severity']}): {info['description']} — {rationale}"
        )
        findings.append(finding_text)

        rec_text = _contextual_permission_recommendation(
            permission, info["severity"], is_justified, app_purpose
        )
        if not is_justified:
            recommendations.append(rec_text)
            structured_findings.append({
                "severity": info["severity"],
                "title": f"{app_name}: Unexpected '{permission}' permission ({app_purpose or 'Unspecified'})",
                "recommendation": rec_text,
                "is_issue": True
            })

        detailed_evaluations.append({
            "permission": permission,
            "severity": info["severity"],
            "risk_category": info.get("risk_category", "General"),
            "base_points": info["points"],
            "effective_points": effective_points,
            "is_justified": is_justified,
            "status_label": "Functionally Justified" if is_justified else "Excessive / Review Needed",
            "rationale": rationale,
            "description": info["description"],
            "why_sensitive": info.get("why_sensitive", info["description"]),
            "recommendation": rec_text
        })

    # Compute relative contribution share for each permission
    for item in detailed_evaluations:
        item["contribution_percent"] = (
            round((item["effective_points"] / risk_points) * 100, 1) if risk_points > 0 else 0.0
        )

    if not recommendations:
        recommendations.append(
            "Priority LOW: Requested permissions appear proportionate to the stated functionality; "
            "continue preferring 'While using the app' scoping."
        )

    score = calculate_score(risk_points)

    return {
        "category": "App Permissions",
        "app_name": app_name,
        "app_purpose": app_purpose,
        "score": score,
        "risk_level": get_risk_level(score),
        "risk_points": risk_points,
        "findings": findings,
        "recommendations": recommendations,
        "details": detailed_evaluations,
        "structured_findings": structured_findings,
        "assessment_type": "SELF_REPORTED"
    }


def assess_account_security(
    reused_password: bool,
    mfa_enabled: bool,
    recovery_updated: bool,
    password_manager: bool,
    uses_passphrases: bool = False
) -> Dict[str, Any]:
    """Evaluate account security practices and password hygiene.

    PRIVACY INVARIANT: Never accepts, requests, or stores actual passwords.
    """
    risk_points = 0
    findings: List[str] = []
    recommendations: List[str] = []
    structured_findings: List[Dict[str, Any]] = []
    checks: List[Dict[str, Any]] = []

    # 1. Password reuse
    if reused_password:
        risk_points += 35
        f_txt = "CRITICAL: Password reuse reported across multiple online accounts."
        r_txt = (
            "Priority HIGH: Cease password reuse immediately. If one service suffers a credential leak, "
            "attackers use automated credential stuffing to breach all other accounts sharing that password."
        )
        findings.append(f_txt)
        recommendations.append(r_txt)
        structured_findings.append({"severity": "CRITICAL", "title": f_txt, "recommendation": r_txt, "is_issue": True})
        checks.append({"control": "Unique Passwords", "status": "FAIL", "impact": -35})
    else:
        findings.append("Secure practice: Unique passwords used across different services.")
        checks.append({"control": "Unique Passwords", "status": "PASS", "impact": 0})

    # 2. Multi-Factor Authentication
    if not mfa_enabled:
        risk_points += 30
        f_txt = "HIGH RISK: Multi-Factor Authentication (MFA) is not enabled on primary accounts."
        r_txt = (
            "Priority HIGH: Enable MFA on email, banking, and social accounts using an authenticator app "
            "or hardware security key (avoid SMS-only 2FA where app-based TOTP or FIDO2 is supported)."
        )
        findings.append(f_txt)
        recommendations.append(r_txt)
        structured_findings.append({"severity": "HIGH", "title": f_txt, "recommendation": r_txt, "is_issue": True})
        checks.append({"control": "Multi-Factor Authentication (MFA)", "status": "FAIL", "impact": -30})
    else:
        findings.append("Secure practice: Multi-Factor Authentication (MFA) is actively enabled.")
        checks.append({"control": "Multi-Factor Authentication (MFA)", "status": "PASS", "impact": 0})

    # 3. Account recovery
    if not recovery_updated:
        risk_points += 15
        f_txt = "MEDIUM RISK: Account recovery details (backup phone/email) have not been reviewed recently."
        r_txt = (
            "Priority MEDIUM: Verify recovery phone numbers, backup emails, and printed MFA backup codes "
            "to prevent account lockout or SIM-swap hijacking."
        )
        findings.append(f_txt)
        recommendations.append(r_txt)
        structured_findings.append({"severity": "MEDIUM", "title": f_txt, "recommendation": r_txt, "is_issue": True})
        checks.append({"control": "Verified Recovery Options", "status": "FAIL", "impact": -15})
    else:
        findings.append("Secure practice: Recovery telephone and secondary emails are up-to-date.")
        checks.append({"control": "Verified Recovery Options", "status": "PASS", "impact": 0})

    # 4. Password manager
    if not password_manager:
        risk_points += 15
        f_txt = "MEDIUM RISK: No dedicated password manager or password vault is used."
        r_txt = (
            "Priority MEDIUM: Adopt an encrypted password manager (e.g., Bitwarden, 1Password, or KeePass) "
            "to generate and store 16+ character unique passwords."
        )
        findings.append(f_txt)
        recommendations.append(r_txt)
        structured_findings.append({"severity": "MEDIUM", "title": f_txt, "recommendation": r_txt, "is_issue": True})
        checks.append({"control": "Password Manager Adoption", "status": "FAIL", "impact": -15})
    else:
        findings.append("Secure practice: Reputable password manager is used for credential storage.")
        checks.append({"control": "Password Manager Adoption", "status": "PASS", "impact": 0})

    # 5. Passphrases (only reduces risk if MFA is enabled or other gaps are minor)
    if uses_passphrases:
        if mfa_enabled:
            risk_points = max(0, risk_points - 5)
        findings.append("Positive habit: Uses long multi-word passphrases (16+ characters).")
        checks.append({"control": "Long Passphrases", "status": "PASS", "impact": 5 if mfa_enabled else 0})
    else:
        checks.append({"control": "Long Passphrases", "status": "OPTIONAL", "impact": 0})

    score = calculate_score(risk_points)
    # Security invariant: lack of MFA prevents achieving LOW risk
    if not mfa_enabled and score >= 75:
        score = 70

    return {
        "category": "Account Security",
        "score": score,
        "risk_level": get_risk_level(score),
        "risk_points": risk_points,
        "findings": findings,
        "recommendations": recommendations,
        "structured_findings": structured_findings,
        "checks": checks,
        "assessment_type": "SELF_REPORTED"
    }


def assess_extensions(
    permissions: List[str],
    verified_source: bool,
    extension_name: str = "Extension"
) -> Dict[str, Any]:
    """Manual review assessment for browser extensions."""
    risk_points = 0
    findings: List[str] = []
    recommendations: List[str] = []
    structured_findings: List[Dict[str, Any]] = []

    sensitive = {
        "Read browsing history": (20, "MEDIUM", "Can log every URL visited across tabs."),
        "Read and change all website data": (35, "CRITICAL", "Can access passwords, cookies, and page DOM on all sites."),
        "Manage downloads": (15, "LOW", "Can initiate and inspect file downloads."),
        "Access clipboard": (20, "HIGH", "Can read copied text such as passwords or verification codes."),
        "Inspect network traffic / block requests": (20, "HIGH", "Can observe or intercept browser web requests."),
        "Communicate with native desktop apps": (25, "CRITICAL", "Can exchange messages with local programs outside the browser.")
    }

    for permission in permissions:
        points, sev, desc = sensitive.get(permission, (5, "LOW", "Standard extension permission."))
        risk_points += points
        f_txt = f"Permission '{permission}' ({sev}): {desc}"
        r_txt = f"Priority {'HIGH' if sev in ('CRITICAL', 'HIGH') else 'MEDIUM'}: Verify whether '{extension_name}' strictly needs '{permission}'."
        findings.append(f_txt)
        recommendations.append(r_txt)
        structured_findings.append({"severity": sev, "title": f"{extension_name}: {permission}", "recommendation": r_txt, "is_issue": True})

    if not verified_source:
        risk_points += 25
        f_txt = "HIGH RISK: Extension is not from an officially verified developer or official browser store."
        r_txt = "Priority HIGH: Install extensions only from official stores (Microsoft Edge Add-ons, Chrome Web Store) with verified publishers."
        findings.append(f_txt)
        recommendations.append(r_txt)
        structured_findings.append({"severity": "HIGH", "title": f"{extension_name}: Unverified source", "recommendation": r_txt, "is_issue": True})
    else:
        findings.append("Extension is sourced from an official browser store / verified publisher.")

    score = calculate_score(risk_points)

    return {
        "category": "Extension Security",
        "extension_name": extension_name,
        "score": score,
        "risk_level": get_risk_level(score),
        "risk_points": risk_points,
        "findings": findings,
        "recommendations": recommendations or ["Priority LOW: Permissions are proportionate and source is verified."],
        "structured_findings": structured_findings,
        "assessment_type": "SELF_REPORTED"
    }


def assess_device_security(
    updates: bool,
    firewall: bool,
    antivirus: bool,
    screen_lock: bool,
    encryption: bool
) -> Dict[str, Any]:
    """Evaluate self-reported device security configuration."""
    checks = {
        "Operating System Updates": (updates, 25, "HIGH", "System lacks latest security patches for known vulnerabilities."),
        "Firewall": (firewall, 20, "HIGH", "Inbound port protection is disabled, exposing network services."),
        "Antivirus Protection": (antivirus, 25, "HIGH", "Real-time malware protection is absent."),
        "Screen Lock": (screen_lock, 15, "MEDIUM", "Workstation lacks automated lock on timeout against physical access."),
        "Device Encryption": (encryption, 15, "MEDIUM", "Storage volumes are unencrypted, vulnerable to offline extraction.")
    }

    risk_points = 0
    findings: List[str] = []
    recommendations: List[str] = []
    structured_findings: List[Dict[str, Any]] = []

    for feature, (enabled, points, sev, warning) in checks.items():
        if not enabled:
            risk_points += points
            f_txt = f"{feature} disabled: {warning}"
            r_txt = f"Priority {sev}: Enable {feature} in system settings immediately."
            findings.append(f_txt)
            recommendations.append(r_txt)
            structured_findings.append({"severity": sev, "title": f"Device: {feature} disabled", "recommendation": r_txt, "is_issue": True})
        else:
            findings.append(f"{feature}: Confirmed enabled.")

    score = calculate_score(risk_points)

    return {
        "category": "Device Security",
        "score": score,
        "risk_level": get_risk_level(score),
        "risk_points": risk_points,
        "findings": findings,
        "recommendations": recommendations or ["Priority LOW: All self-reported core security controls are enabled."],
        "structured_findings": structured_findings,
        "assessment_type": "SELF_REPORTED"
    }
