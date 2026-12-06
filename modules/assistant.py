"""AEGIS Security Assistant.

Provides context-aware explanations for:
- Cybersecurity terminology and permission risks
- Observed/saved security assessment results
- Risk classifications and scoring conventions
- Prioritized security recommendations and digital safety practices

Explicitly distinguishes ACTUAL ASSESSMENT INFORMATION (from local SQLite and
active session results) from GENERAL GUIDANCE.

Works 100% offline without any external API key. Optionally supports an
OpenAI-compatible API when `AEGIS_AI_API_KEY` or `OPENAI_API_KEY` is set in
environment variables (never hardcoded or persisted in SQLite).
"""

import json
import os
from typing import Any, Dict, List, Optional

import requests

CYBERSECURITY_GLOSSARY: Dict[str, Dict[str, str]] = {
    "mfa": {
        "title": "Multi-Factor Authentication (MFA / 2FA)",
        "summary": (
            "MFA requires at least two independent proofs of identity before granting access "
            "(something you know like a password + something you have like an authenticator app or hardware key)."
        ),
        "guidance": "Prefer app-based TOTP (e.g., Aegis Authenticator, Bitwarden, Google Authenticator) or FIDO2 security keys over SMS 2FA."
    },
    "credential stuffing": {
        "title": "Credential Stuffing",
        "summary": (
            "An automated attack where leaked username/password pairs from one breached website "
            "are replayed across banking, email, and social services."
        ),
        "guidance": "Use a password manager to generate unique 16+ character passwords for every account."
    },
    "bitlocker": {
        "title": "BitLocker & Device Encryption",
        "summary": (
            "Full-disk encryption protects stored files by encrypting drive sectors so they cannot be "
            "read if a laptop is lost, stolen, or booted externally."
        ),
        "guidance": "Verify encryption under Windows Settings > Privacy & security > Device encryption and back up your recovery key."
    },
    "accessibility": {
        "title": "Accessibility Permission",
        "summary": (
            "A high-privilege OS capability built for screen readers and assistive tools that can observe "
            "on-screen text, read notifications, and simulate clicks or keystrokes across apps."
        ),
        "guidance": "Grant Accessibility access only to verified assistive or automation utilities you explicitly trust."
    },
    "<all_urls>": {
        "title": "Broad Host Permission (<all_urls> / *://*/*)",
        "summary": (
            "Allows a browser extension to read and modify webpage content, form inputs, and cookies "
            "on every site you visit—including webmail and online banking."
        ),
        "guidance": "Legitimate ad blockers or password managers may require this, but you can restrict extensions to 'On click' or specific sites."
    },
    "manifest": {
        "title": "Browser Extension Manifest V2 vs V3",
        "summary": (
            "Extensions declare capabilities in manifest.json. Manifest V3 separates API permissions from "
            "host_permissions and replaces blocking webRequest with declarativeNetRequest."
        ),
        "guidance": "Inspect both API permissions and host_permissions before installing or keeping an extension enabled."
    },
    "shap": {
        "title": "SHAP (SHapley Additive exPlanations)",
        "summary": (
            "A game-theoretic explainability method showing how each input feature (permission or app category) "
            "pushed the Random Forest ML model toward High Risk (+) or Low Risk (-)."
        ),
        "guidance": "Positive SHAP values increase predicted anomaly probability; negative values reduce it."
    },
    "firewall": {
        "title": "Windows Host Firewall",
        "summary": (
            "Filters unsolicited inbound and outbound network traffic across Domain, Private, and "
            "Public profiles to protect exposed local ports."
        ),
        "guidance": "Keep all three firewall profiles enabled, especially the Public profile on shared Wi-Fi."
    },
    "defender": {
        "title": "Microsoft Defender & Real-Time Protection",
        "summary": (
            "Built-in endpoint protection that continuously scans files, scripts, and processes against "
            "malware signatures and behavioral heuristics."
        ),
        "guidance": "Ensure AntivirusEnabled and RealTimeProtectionEnabled remain active unless managed by a trusted third-party AV."
    },
    "least privilege": {
        "title": "Principle of Least Privilege",
        "summary": (
            "Apps, extensions, and user accounts should receive only the minimum permissions strictly "
            "necessary to perform their stated function."
        ),
        "guidance": "Audit apps periodically and revoke unused Location, Camera, Microphone, SMS, or Contacts permissions."
    }
}


def get_ai_config() -> Dict[str, Any]:
    """Read optional external AI API configuration strictly from environment variables."""
    api_key = os.environ.get("AEGIS_AI_API_KEY") or os.environ.get("OPENAI_API_KEY") or ""
    base_url = os.environ.get("AEGIS_AI_BASE_URL", "https://api.openai.com/v1/chat/completions")
    model = os.environ.get("AEGIS_AI_MODEL", "gpt-4o-mini")
    return {
        "api_configured": bool(api_key.strip()),
        "base_url": base_url,
        "model": model,
        "env_var_used": "AEGIS_AI_API_KEY" if os.environ.get("AEGIS_AI_API_KEY") else (
            "OPENAI_API_KEY" if os.environ.get("OPENAI_API_KEY") else "None"
        )
    }


def _build_actual_assessment_block(
    summary: Dict[str, Any],
    recommendations: List[Dict[str, Any]],
    unresolved_findings: Optional[List[Dict[str, Any]]] = None
) -> str:
    """Summarize strictly observed/saved assessment facts without fabrication."""
    overall = summary.get("overall_score")
    tier = summary.get("risk_level", "UNASSESSED")
    coverage = summary.get("coverage_percent", 0)

    if overall is None:
        return (
            "- **Status:** Unassessed (`0%` coverage — no assessment modules have been saved or evaluated in this session).\n"
            "- **Observed Pillars:** None yet. Run PermissionGuard, Account Security, Extension Scanner, or Device Security to generate verified findings."
        )

    lines = [
        f"- **Overall Safety Score:** `{overall}/100` (**{tier} RISK**, Risk Exposure: `{summary.get('risk_exposure', 100 - overall)}/100`)",
        f"- **Assessment Coverage:** `{summary.get('assessed_count', 0)}/{summary.get('total_categories', 4)}` pillars (`{coverage}%`)",
    ]

    for b in summary.get("category_breakdowns", []):
        if b.get("score") is None:
            lines.append(f"- **{b['category']}:** Unassessed")
        else:
            src = b.get("assessment_type", "SELF_REPORTED").replace("_", " ").lower()
            lines.append(f"- **{b['category']}:** `{b['score']}/100` ({b['risk_level']} risk • {src})")

    if unresolved_findings:
        lines.append(f"- **Tracked Open Findings:** `{len(unresolved_findings)}` unresolved item(s) in Security History.")

    if recommendations:
        top = recommendations[0]
        lines.append(f"- **Top Queued Action:** `[{top['priority']}]` ({top['category']}) {top['action']}")

    return "\n".join(lines)


def _explain_risk_classifications() -> str:
    """Return general guidance explaining AEGIS scoring and risk tiers."""
    return (
        "AEGIS reports a **0–100 Safety Score** where **higher scores mean stronger security**:\n"
        "- **75 – 100 (`LOW` Risk):** Strong defensive baseline; only minor or optional improvements remain.\n"
        "- **50 – 74 (`MEDIUM` Risk):** Notable gaps or broad permissions that should be reviewed and tightened.\n"
        "- **0 – 49 (`HIGH` Risk):** Critical exposure (e.g., reused passwords, disabled firewall, or severe permission anomalies).\n"
        "- **`UNKNOWN` / `UNASSESSED`:** Insufficient verified data (restricted OS check or unrun module). "
        "AEGIS never assumes an unknown result is secure.\n\n"
        "Each pillar (`App Permissions`, `Account Security`, `Browser Extensions`, `Device / Windows Security`) "
        "carries an equal **25% weight**, re-normalized across assessed pillars."
    )


def _explain_recommendations(recommendations: List[Dict[str, Any]]) -> str:
    """Summarize prioritized remediation steps or general hardening guidance."""
    if not recommendations:
        return (
            "No active remediation items are currently queued from assessments. "
            "As general baseline guidance: enable app-based MFA everywhere, avoid password reuse, "
            "restrict broad `<all_urls>` browser extensions, and keep Windows Defender & Firewall active."
        )

    lines = ["Prioritized remediation actions derived from your active findings:"]
    for idx, rec in enumerate(recommendations[:5], start=1):
        lines.append(
            f"{idx}. **[PRIORITY {rec['priority']} | {rec.get('resolution_status', 'ACTIVE')}] {rec['category']}**\n"
            f"   - *Action:* {rec['action']}\n"
            f"   - *Why it matters:* {rec['why_it_matters']}"
        )
    return "\n".join(lines)


def generate_local_response(
    query: str,
    summary: Optional[Dict[str, Any]] = None,
    recommendations: Optional[List[Dict[str, Any]]] = None,
    unresolved_findings: Optional[List[Dict[str, Any]]] = None
) -> str:
    """Produce a structured local explanation separating Actual Assessment Data vs General Guidance."""
    q = (query or "").strip().lower()
    summary = summary or {}
    recommendations = recommendations or []

    actual_block = _build_actual_assessment_block(summary, recommendations, unresolved_findings)

    # Determine General Guidance block
    matched_topics = []
    for key, entry in CYBERSECURITY_GLOSSARY.items():
        if key in q or (key == "mfa" and ("2fa" in q or "two-factor" in q or "multi-factor" in q)):
            matched_topics.append(entry)
        elif key == "<all_urls>" and ("all_urls" in q or "host permission" in q or "broad website" in q):
            matched_topics.append(entry)
        elif key == "bitlocker" and ("encryption" in q):
            matched_topics.append(entry)
        elif key == "shap" and ("machine learning" in q or "random forest" in q or "explainab" in q):
            matched_topics.append(entry)

    if not q:
        guidance_block = (
            "Ask me about cybersecurity concepts (e.g., *MFA*, *BitLocker*, *SHAP*, *<all_urls>*), "
            "how AEGIS risk classifications work, your current assessment results, or what to prioritize first."
        )
    elif matched_topics:
        parts = []
        for entry in matched_topics[:2]:
            parts.append(
                f"**{entry['title']}**\n"
                f"{entry['summary']}\n\n"
                f"*Best-Practice Guidance:* {entry['guidance']}"
            )
        guidance_block = "\n\n---\n\n".join(parts)
    elif any(w in q for w in ("classif", "tier", "score mean", "higher score", "low risk", "high risk", "unknown")):
        guidance_block = _explain_risk_classifications()
    elif any(w in q for w in ("recommend", "fix", "improve", "next step", "action", "remediat")):
        guidance_block = _explain_recommendations(recommendations)
    elif any(w in q for w in ("result", "my score", "posture", "status", "assess", "summary", "how am i", "audit")):
        guidance_block = _explain_risk_classifications()
    else:
        topic_list = ", ".join(f"`{v['title']}`" for v in list(CYBERSECURITY_GLOSSARY.values())[:6])
        guidance_block = (
            "You can ask about specific concepts such as "
            f"{topic_list}, or ask *\"How are risk classifications calculated?\"* or *\"What should I fix first?\"*."
        )

    return (
        "#### 📊 Actual Assessment Information\n"
        f"{actual_block}\n\n"
        "---\n\n"
        "#### 📘 General Guidance & Explanation\n"
        f"{guidance_block}"
    )


def ask_security_assistant(
    query: str,
    summary: Optional[Dict[str, Any]] = None,
    recommendations: Optional[List[Dict[str, Any]]] = None,
    unresolved_findings: Optional[List[Dict[str, Any]]] = None,
    use_external_ai: bool = False
) -> Dict[str, Any]:
    """Answer a security question locally or optionally via env-configured AI API."""
    local_answer = generate_local_response(query, summary, recommendations, unresolved_findings)

    if not use_external_ai:
        return {"answer": local_answer, "mode": "LOCAL", "note": None}

    cfg = get_ai_config()
    if not cfg["api_configured"]:
        return {
            "answer": local_answer,
            "mode": "LOCAL",
            "note": "No external AI API key found in environment variables (AEGIS_AI_API_KEY / OPENAI_API_KEY). Used offline engine."
        }

    api_key = os.environ.get("AEGIS_AI_API_KEY") or os.environ.get("OPENAI_API_KEY")
    context_payload = {
        "overall_score": (summary or {}).get("overall_score"),
        "risk_level": (summary or {}).get("risk_level"),
        "coverage_percent": (summary or {}).get("coverage_percent"),
        "pillars": [
            {"category": p["category"], "score": p["score"], "risk_level": p["risk_level"]}
            for p in (summary or {}).get("category_breakdowns", [])
        ],
        "top_recommendations": [
            {"priority": r["priority"], "category": r["category"], "action": r["action"]}
            for r in (recommendations or [])[:5]
        ]
    }

    system_prompt = (
        "You are AEGIS Assistant for AEGIS (Personal Digital Safety Intelligence). "
        "Always clearly separate 'Actual Assessment Information' (strictly from the provided JSON context; "
        "never fabricate scores or findings) from 'General Guidance'. Never ask for passwords. "
        "Higher AEGIS Safety Scores (0-100) indicate better security."
    )

    try:
        resp = requests.post(
            cfg["base_url"],
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json"
            },
            json={
                "model": cfg["model"],
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {
                        "role": "user",
                        "content": f"Verified AEGIS context: {json.dumps(context_payload)}\n\nQuestion: {query}"
                    }
                ],
                "temperature": 0.3,
                "max_tokens": 550
            },
            timeout=15
        )
        resp.raise_for_status()
        data = resp.json()
        content = data["choices"][0]["message"]["content"].strip()
        return {"answer": content, "mode": "EXTERNAL_API", "note": f"Answered via {cfg['model']}"}
    except Exception as exc:
        return {
            "answer": local_answer,
            "mode": "LOCAL",
            "note": f"External AI API unavailable ({exc}); seamlessly fell back to offline assistant."
        }
