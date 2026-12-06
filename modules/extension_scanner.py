"""Browser Extension Security Scanner for AEGIS.

Performs read-only inspection of locally installed Chromium/Edge extension manifests
(when profile folders exist and are readable), supports manual `manifest.json`
inspection, evaluates declared API and host permissions, and produces transparent,
non-punitive risk explanations.

Never labels an extension as malicious solely from permission declarations, and
never claims automatic browser scanning when profile access is unavailable.
"""

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from modules.risk_engine import classify_risk

# Known sensitive extension permissions and human-readable risk explanations
SENSITIVE_PERMISSIONS: Dict[str, Dict[str, Any]] = {
    "webRequest": {
        "points": 20,
        "severity": "HIGH",
        "description": "Can inspect, intercept, or analyze web traffic in transit."
    },
    "webRequestBlocking": {
        "points": 25,
        "severity": "CRITICAL",
        "description": "Can intercept and block or modify network requests before delivery (common in ad blockers)."
    },
    "declarativeNetRequest": {
        "points": 10,
        "severity": "MEDIUM",
        "description": "Can apply rule-based content blocking without reading full page traffic (Manifest V3)."
    },
    "scripting": {
        "points": 15,
        "severity": "HIGH",
        "description": "Can execute JavaScript code within active webpages."
    },
    "debugger": {
        "points": 30,
        "severity": "CRITICAL",
        "description": "Can attach to browser developer tools protocol and inspect/control browser internals."
    },
    "cookies": {
        "points": 20,
        "severity": "HIGH",
        "description": "Can read, set, and delete website session and authentication cookies."
    },
    "history": {
        "points": 15,
        "severity": "MEDIUM",
        "description": "Can read, query, and modify your browsing history."
    },
    "tabs": {
        "points": 10,
        "severity": "MEDIUM",
        "description": "Can access tab URLs, titles, and manage browser tabs."
    },
    "management": {
        "points": 15,
        "severity": "HIGH",
        "description": "Can inspect, enable, disable, or uninstall other browser extensions."
    },
    "downloads": {
        "points": 10,
        "severity": "LOW",
        "description": "Can initiate and manage file downloads."
    },
    "clipboardRead": {
        "points": 20,
        "severity": "HIGH",
        "description": "Can read copied data from the clipboard, which may include passwords or crypto keys."
    },
    "clipboardWrite": {
        "points": 10,
        "severity": "LOW",
        "description": "Can insert content into your clipboard."
    },
    "nativeMessaging": {
        "points": 25,
        "severity": "CRITICAL",
        "description": "Can communicate directly with external native applications on your computer."
    },
    "proxy": {
        "points": 20,
        "severity": "HIGH",
        "description": "Can re-route browser web traffic through a custom proxy server."
    },
    "geolocation": {
        "points": 15,
        "severity": "MEDIUM",
        "description": "Can access your physical geographic location."
    },
    "privacy": {
        "points": 15,
        "severity": "MEDIUM",
        "description": "Can toggle browser privacy settings."
    }
}


def get_edge_user_data_dir() -> Path:
    """Return the default Microsoft Edge User Data directory for Windows."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "Microsoft" / "Edge" / "User Data"
    return Path.home() / "AppData" / "Local" / "Microsoft" / "Edge" / "User Data"


def get_browser_user_data_dirs() -> Dict[str, Path]:
    """Return standard local Chromium-based browser User Data paths on Windows."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    base = Path(local_app_data) if local_app_data else (Path.home() / "AppData" / "Local")
    return {
        "Microsoft Edge": base / "Microsoft" / "Edge" / "User Data",
        "Google Chrome": base / "Google" / "Chrome" / "User Data",
        "Brave Browser": base / "BraveSoftware" / "Brave-Browser" / "User Data",
    }


def detect_available_browsers() -> List[Dict[str, Any]]:
    """Detect which Chromium-based browsers have local profile directories available."""
    available = []
    for name, path in get_browser_user_data_dirs().items():
        if _safe_is_dir(path):
            profiles = detect_edge_profiles(path)
            if profiles:
                available.append({
                    "browser": name,
                    "user_data_dir": str(path),
                    "profiles": profiles
                })
    return available


def detect_edge_profiles(user_data_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Detect available Chromium/Edge profiles (Default, Profile 1, etc.)."""
    base_dir = user_data_dir or get_edge_user_data_dir()
    profiles: List[Dict[str, Any]] = []

    try:
        if not base_dir.exists() or not base_dir.is_dir():
            return profiles

        for item in sorted(base_dir.iterdir(), key=lambda p: p.name):
            try:
                if item.is_dir():
                    if item.name == "Default" or item.name.startswith("Profile "):
                        extensions_path = item / "Extensions"
                        pref_path = item / "Preferences"
                        profiles.append({
                            "name": item.name,
                            "path": str(item),
                            "has_extensions": _safe_is_dir(extensions_path),
                            "has_preferences": _safe_exists(pref_path)
                        })
            except (PermissionError, OSError):
                continue
    except (PermissionError, OSError):
        pass

    return profiles


def _safe_exists(path: Path) -> bool:
    """Check if a path exists without raising PermissionError."""
    try:
        return path.exists()
    except (PermissionError, OSError):
        return False


def _safe_is_dir(path: Path) -> bool:
    """Check if a path is a directory without raising PermissionError."""
    try:
        return path.is_dir()
    except (PermissionError, OSError):
        return False


def get_extension_states(profile_dir: Path) -> Dict[str, int]:
    """Read extension enabled/disabled states from Chromium Preferences file.

    State codes in Chromium:
    1 = ENABLED
    0 = DISABLED
    """
    pref_file = profile_dir / "Preferences"
    secure_pref_file = profile_dir / "Secure Preferences"

    target_file = None
    if _safe_exists(pref_file) and pref_file.is_file():
        target_file = pref_file
    elif _safe_exists(secure_pref_file) and secure_pref_file.is_file():
        target_file = secure_pref_file

    if not target_file:
        return {}

    try:
        with open(target_file, "r", encoding="utf-8", errors="ignore") as file:
            preferences = json.load(file)

        settings = (
            preferences.get("extensions", {})
            .get("settings", {})
        )

        return {
            ext_id: details.get("state")
            for ext_id, details in settings.items()
            if isinstance(details, dict) and "state" in details
        }
    except (OSError, PermissionError, json.JSONDecodeError):
        return {}


def _resolve_localized_name(version_dir: Path, raw_name: str) -> str:
    """Resolve localized extension name if raw name is a placeholder like __MSG_appName__."""
    if not isinstance(raw_name, str) or not (raw_name.startswith("__MSG_") and raw_name.endswith("__")):
        return str(raw_name)

    key = raw_name[6:-2]
    locales_dir = version_dir / "_locales"

    if not _safe_is_dir(locales_dir):
        return raw_name

    candidate_locales = ["en", "en_US", "en_GB"]
    try:
        for sub in locales_dir.iterdir():
            if sub.is_dir() and sub.name not in candidate_locales:
                candidate_locales.append(sub.name)
    except (PermissionError, OSError):
        pass

    for loc in candidate_locales:
        msg_file = locales_dir / loc / "messages.json"
        if _safe_exists(msg_file):
            try:
                with open(msg_file, "r", encoding="utf-8", errors="ignore") as f:
                    messages = json.load(f)
                    if key in messages and isinstance(messages[key], dict) and "message" in messages[key]:
                        return messages[key]["message"]
                    for k, val in messages.items():
                        if k.lower() == key.lower() and isinstance(val, dict) and "message" in val:
                            return val["message"]
            except (OSError, PermissionError, json.JSONDecodeError):
                continue

    return raw_name


def _version_sort_key(folder_name: str) -> Tuple[int, ...]:
    """Parse version string (e.g., '1.58.0_0') into a sortable numeric tuple."""
    nums = re.findall(r"\d+", folder_name)
    return tuple(int(n) for n in nums) if nums else (0,)


def separate_permissions(manifest: Dict[str, Any]) -> Tuple[List[str], List[str], List[str], List[str]]:
    """Extract and separate API permissions, host permissions, and optional permissions.

    Handles differences between Chrome/Edge Manifest V2 and Manifest V3.
    """
    raw_permissions = manifest.get("permissions", [])
    raw_host_permissions = manifest.get("host_permissions", [])
    raw_optional_permissions = manifest.get("optional_permissions", [])
    raw_optional_hosts = manifest.get("optional_host_permissions", [])

    api_permissions: List[str] = []
    host_permissions = [p for p in raw_host_permissions if isinstance(p, str)] if isinstance(raw_host_permissions, list) else []
    optional_permissions: List[str] = []
    optional_host_permissions = [p for p in raw_optional_hosts if isinstance(p, str)] if isinstance(raw_optional_hosts, list) else []

    url_pattern = re.compile(r"^(\*|https?|file|ftp)://", re.IGNORECASE)

    if isinstance(raw_permissions, list):
        for p in raw_permissions:
            if not isinstance(p, str):
                continue
            if p == "<all_urls>" or url_pattern.match(p) or p == "*":
                if p not in host_permissions:
                    host_permissions.append(p)
            else:
                api_permissions.append(p)

    if isinstance(raw_optional_permissions, list):
        for p in raw_optional_permissions:
            if not isinstance(p, str):
                continue
            if p == "<all_urls>" or url_pattern.match(p) or p == "*":
                if p not in optional_host_permissions:
                    optional_host_permissions.append(p)
            else:
                optional_permissions.append(p)

    return api_permissions, host_permissions, optional_permissions, optional_host_permissions


def calculate_extension_risk(manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Calculate transparent permission risk score and explain findings in plain language.

    Uses unified AEGIS Safety Score thresholds:
    - 75-100: LOW risk
    - 50-74: MEDIUM risk
    - 0-49: HIGH risk
    """
    api_perms, host_perms, opt_perms, opt_host_perms = separate_permissions(manifest)

    risk_points = 0
    findings: List[str] = []
    explanations: List[Dict[str, Any]] = []

    for perm in api_perms:
        if perm in SENSITIVE_PERMISSIONS:
            info = SENSITIVE_PERMISSIONS[perm]
            risk_points += info["points"]
            findings.append(f"Declared sensitive permission: '{perm}' [{info['severity']}]")
            explanations.append({
                "permission": perm,
                "severity": info["severity"],
                "points": info["points"],
                "simple_explanation": info["description"]
            })
        else:
            risk_points += 2

    broad_patterns = {"<all_urls>", "*://*/*", "https://*/*", "http://*/*", "*"}
    has_universal_host = any(p in broad_patterns for p in host_perms)

    if has_universal_host:
        risk_points += 35
        findings.append("Broad Website Access: Requests permission to access all websites you visit.")
        explanations.append({
            "permission": "Host: Broad Website Access",
            "severity": "CRITICAL",
            "points": 35,
            "simple_explanation": (
                "The extension can read, modify, or inject content into every webpage you browse "
                "(including banking portals, webmail, and login screens). Restrict to 'On click' if unneeded."
            )
        })
    elif host_perms:
        scoped_points = min(len(host_perms) * 5, 20)
        risk_points += scoped_points
        findings.append(f"Scoped Host Access: Declares access to {len(host_perms)} specific web domain(s).")
        explanations.append({
            "permission": f"Host: Scoped ({len(host_perms)} domains)",
            "severity": "MEDIUM",
            "points": scoped_points,
            "simple_explanation": (
                f"The extension can interact only with specific declared domains ({', '.join(host_perms[:3])}"
                + (", ..." if len(host_perms) > 3 else "") + ")."
            )
        })

    if opt_perms or opt_host_perms:
        total_opt = len(opt_perms) + len(opt_host_perms)
        findings.append(f"Declares {total_opt} optional permission(s) requested on-demand.")

    risk_points = min(max(risk_points, 0), 100)
    safety_score = 100 - risk_points
    risk_level = classify_risk(safety_score)

    recommendations: List[str] = []
    if has_universal_host:
        recommendations.append(
            "Priority HIGH: Review whether this extension genuinely requires access to all websites. "
            "In browser extension settings, restrict site access to 'On click' or 'On specific sites'."
        )
    if any(p in api_perms for p in ("webRequestBlocking", "debugger", "nativeMessaging")):
        recommendations.append(
            "Priority MEDIUM: This extension declares high-privilege browser or native host capabilities. "
            "Confirm the publisher is verified in your browser's official add-on store."
        )
    if not recommendations:
        recommendations.append(
            "Priority LOW: Declared permissions appear proportionate for standard browser utility features."
        )

    return {
        "risk_points": risk_points,
        "risk_level": risk_level,
        "safety_score": safety_score,
        "findings": findings,
        "explanations": explanations,
        "recommendations": recommendations,
        "permissions": api_perms,
        "host_permissions": host_perms,
        "optional_permissions": opt_perms,
        "optional_host_permissions": opt_host_perms
    }


def analyze_manifest_json(raw_json: str) -> Dict[str, Any]:
    """Parse and evaluate a user-supplied browser extension manifest.json string."""
    if not raw_json or not raw_json.strip():
        return {"error": "Manifest JSON input is empty."}

    try:
        manifest = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return {"error": f"Invalid JSON format: {exc}"}

    if not isinstance(manifest, dict):
        return {"error": "Manifest JSON must represent a JSON object."}

    assessment = calculate_extension_risk(manifest)
    return {
        "error": None,
        "id": "manual_manifest",
        "name": str(manifest.get("name", "Uploaded Manifest Extension")),
        "version": str(manifest.get("version", "Unknown")),
        "manifest_version": manifest.get("manifest_version", "Unknown"),
        "status": "MANUAL_REVIEW",
        **assessment
    }


def scan_edge_extensions(profile_path: Optional[str] = None) -> Dict[str, Any]:
    """Inspect installed Chromium/Edge extension manifests in read-only mode."""
    if profile_path:
        profile_dir = Path(profile_path)
    else:
        profile_dir = get_edge_user_data_dir() / "Default"

    extensions_dir = profile_dir / "Extensions"

    try:
        if not _safe_exists(profile_dir):
            return {
                "error": f"Browser profile directory was not found at '{profile_dir}'.",
                "extensions": [],
                "scanned_profile": str(profile_dir)
            }
        if not _safe_exists(extensions_dir):
            return {
                "error": None,
                "extensions": [],
                "scanned_profile": str(profile_dir),
                "message": "Extensions directory does not exist or has no extensions installed."
            }
    except (PermissionError, OSError) as e:
        return {
            "error": f"Access denied while reading browser profile directory: {e}.",
            "extensions": [],
            "scanned_profile": str(profile_dir)
        }

    results: List[Dict[str, Any]] = []
    extension_states = get_extension_states(profile_dir)

    try:
        for extension_folder in sorted(extensions_dir.iterdir(), key=lambda p: p.name):
            if not _safe_is_dir(extension_folder):
                continue

            extension_id = extension_folder.name
            if extension_id == "temp":
                continue

            try:
                version_folders = sorted(
                    [folder for folder in extension_folder.iterdir() if _safe_is_dir(folder)],
                    key=lambda p: _version_sort_key(p.name),
                    reverse=True
                )
            except (PermissionError, OSError):
                continue

            for version_folder in version_folders:
                manifest_path = version_folder / "manifest.json"
                if not _safe_exists(manifest_path):
                    continue

                try:
                    with open(manifest_path, "r", encoding="utf-8", errors="ignore") as file:
                        manifest = json.load(file)

                    raw_name = manifest.get("name", "Unknown Extension")
                    resolved_name = _resolve_localized_name(version_folder, raw_name)
                    version = manifest.get("version", "Unknown")
                    manifest_version = manifest.get("manifest_version", 2)

                    assessment = calculate_extension_risk(manifest)

                    state = extension_states.get(extension_id)
                    if state == 1:
                        status = "ENABLED"
                    elif state == 0:
                        status = "DISABLED"
                    else:
                        status = "UNKNOWN"

                    results.append({
                        "id": extension_id,
                        "name": resolved_name,
                        "raw_name": raw_name,
                        "version": version,
                        "manifest_version": manifest_version,
                        "status": status,
                        **assessment
                    })
                    break
                except (OSError, PermissionError, json.JSONDecodeError):
                    continue
    except (PermissionError, OSError) as e:
        return {
            "error": f"Permission denied while reading extension files: {e}",
            "extensions": results,
            "scanned_profile": str(profile_dir)
        }

    return {
        "error": None,
        "extensions": results,
        "scanned_profile": str(profile_dir)
    }


def get_sample_extensions() -> List[Dict[str, Any]]:
    """Return a curated set of realistic sample extensions for evaluation and testing."""
    samples = [
        {
            "name": "uBlock Origin (Ad & Tracker Blocker)",
            "manifest_version": 3,
            "version": "1.58.0",
            "permissions": ["storage", "webRequest", "webRequestBlocking", "tabs"],
            "host_permissions": ["<all_urls>"]
        },
        {
            "name": "Bitwarden Password Manager",
            "manifest_version": 3,
            "version": "2024.4.1",
            "permissions": ["storage", "activeTab", "clipboardWrite", "contextMenus", "alarms"],
            "host_permissions": ["https://*/*", "http://*/*"],
            "optional_permissions": ["clipboardRead"]
        },
        {
            "name": "JSON Formatter & Viewer",
            "manifest_version": 3,
            "version": "2.1.0",
            "permissions": ["activeTab", "scripting"],
            "host_permissions": []
        },
        {
            "name": "Full Page Screen Capture",
            "manifest_version": 2,
            "version": "3.12.0",
            "permissions": ["activeTab", "downloads", "tabs", "<all_urls>"]
        },
        {
            "name": "Minimal Dark Reader Theme",
            "manifest_version": 3,
            "version": "1.0.2",
            "permissions": ["storage"],
            "host_permissions": []
        }
    ]

    evaluated = []
    for idx, s in enumerate(samples):
        assessment = calculate_extension_risk(s)
        status = "ENABLED" if idx % 2 == 0 else "DISABLED"
        evaluated.append({
            "id": f"sample_extension_{idx + 1:03d}",
            "name": s["name"],
            "version": s["version"],
            "manifest_version": s["manifest_version"],
            "status": status,
            **assessment
        })

    return evaluated
