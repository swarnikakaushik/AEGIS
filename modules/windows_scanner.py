"""Windows Security Scanner for AEGIS.

Performs strictly read-only inspection of Windows security controls via PowerShell
and local Windows APIs/WMI without requesting elevated administrator privileges
and without modifying any system configuration.

Invariant: Unavailable or permission-restricted checks are ALWAYS reported as
`UNKNOWN` (never falsely reported as `SECURE`).
"""

import json
import platform
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from modules.risk_engine import classify_risk


def run_powershell(command: str, timeout: int = 15) -> Tuple[Optional[str], Optional[str]]:
    """Run a read-only PowerShell command safely with non-interactive flags."""
    if platform.system() != "Windows":
        return None, "This scanner currently supports Windows systems only."

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy", "Bypass",
                "-Command",
                command
            ],
            capture_output=True,
            text=True,
            timeout=timeout
        )

        stdout = result.stdout.strip() if result.stdout else ""
        stderr = result.stderr.strip() if result.stderr else ""

        if result.returncode != 0:
            return None, stderr or "Command execution returned non-zero exit code."

        if not stdout and stderr:
            return None, stderr

        return stdout, None

    except subprocess.TimeoutExpired:
        return None, f"Inspection timed out after {timeout} seconds."
    except Exception as error:
        return None, str(error)


def check_firewall() -> Dict[str, Any]:
    """Inspect status of Windows Firewall profiles (Domain, Private, Public)."""
    command = """
    try {
        Get-NetFirewallProfile -ErrorAction Stop |
        Select-Object Name, Enabled |
        ConvertTo-Json
    } catch {
        Write-Error $_.Exception.Message
    }
    """
    output, error = run_powershell(command)

    if error:
        return {
            "status": "UNKNOWN",
            "name": "Windows Firewall",
            "details": "Windows restricted access to firewall configuration via CIM/WMI.",
            "technical_details": error,
            "recommendation": (
                "Verify manually in Windows Security: Start > Settings > "
                "Privacy & security > Windows Security > Firewall & network protection."
            )
        }

    try:
        profiles = json.loads(output)
        if isinstance(profiles, dict):
            profiles = [profiles]

        if not profiles:
            return {
                "status": "UNKNOWN",
                "name": "Windows Firewall",
                "details": "No firewall profiles were returned by Windows.",
                "recommendation": "Check Windows Firewall status in Windows Settings."
            }

        disabled = [
            p.get("Name", "Unknown") for p in profiles
            if not p.get("Enabled", False)
        ]

        if disabled:
            return {
                "status": "WARNING",
                "name": "Windows Firewall",
                "details": f"Firewall is currently disabled for: {', '.join(disabled)}.",
                "recommendation": "Priority HIGH: Enable all firewall profiles in Windows Security to protect network ports."
            }

        return {
            "status": "SECURE",
            "name": "Windows Firewall",
            "details": f"All {len(profiles)} detected firewall profiles (Domain/Private/Public) are active.",
            "recommendation": "Maintain default incoming blocking rules."
        }

    except Exception as exc:
        return {
            "status": "UNKNOWN",
            "name": "Windows Firewall",
            "details": "Unable to parse firewall profile response.",
            "technical_details": str(exc)
        }


def check_defender() -> Dict[str, Any]:
    """Inspect Microsoft Defender and registered Windows Security Center antivirus status."""
    command = """
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop |
            Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated, AMServiceEnabled
        $mp | ConvertTo-Json
    } catch {
        try {
            $av = Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop |
                Select-Object displayName, productState
            if ($av) {
                [PSCustomObject]@{ FallbackAV = $av } | ConvertTo-Json -Depth 3
            } else {
                Write-Error "No antivirus provider returned by SecurityCenter2."
            }
        } catch {
            Write-Error $_.Exception.Message
        }
    }
    """
    output, error = run_powershell(command)

    if error:
        return {
            "status": "UNKNOWN",
            "name": "Microsoft Defender",
            "details": "Access to Microsoft Defender status was restricted or third-party AV status could not be queried.",
            "technical_details": error,
            "recommendation": (
                "Verify antivirus status in Windows Security > Virus & threat protection. "
                "If a third-party antivirus is installed, confirm real-time protection is enabled."
            )
        }

    try:
        data = json.loads(output)

        if isinstance(data, dict) and "FallbackAV" in data:
            av_list = data["FallbackAV"]
            if isinstance(av_list, dict):
                av_list = [av_list]
            if av_list:
                active_names = []
                for item in av_list:
                    state = int(item.get("productState", 0))
                    # In Windows SecurityCenter2, bit 0x1000 (4096) indicates enabled scanner
                    if (state & 0x1000) != 0:
                        active_names.append(item.get("displayName", "Registered Antivirus"))
                if active_names:
                    return {
                        "status": "SECURE",
                        "name": "Microsoft Defender",
                        "details": f"Active endpoint protection registered in Windows Security Center: {', '.join(active_names)}.",
                        "recommendation": "Keep antivirus definitions updated automatically."
                    }
                names = [i.get("displayName", "Antivirus") for i in av_list]
                return {
                    "status": "WARNING",
                    "name": "Microsoft Defender",
                    "details": f"Registered antivirus ({', '.join(names)}) did not report active real-time scanning.",
                    "recommendation": "Priority HIGH: Open Windows Security > Virus & threat protection and confirm protection is enabled."
                }

        antivirus = data.get("AntivirusEnabled")
        realtime = data.get("RealTimeProtectionEnabled")
        updated = data.get("AntivirusSignatureLastUpdated")

        if antivirus is None and realtime is None:
            return {
                "status": "UNKNOWN",
                "name": "Microsoft Defender",
                "details": "Defender status fields were not returned.",
                "recommendation": "Review Virus & Threat Protection in Windows Settings."
            }

        findings = []
        if antivirus is False:
            findings.append("Defender antivirus engine is reported disabled.")
        if realtime is False:
            findings.append("Real-time background scanning is turned off.")

        if findings:
            return {
                "status": "WARNING",
                "name": "Microsoft Defender",
                "details": " ".join(findings),
                "recommendation": "Priority HIGH: Turn on Real-time Protection in Windows Security immediately."
            }

        return {
            "status": "SECURE",
            "name": "Microsoft Defender",
            "details": "Antivirus engine and real-time protection are confirmed active.",
            "signature_last_updated": str(updated) if updated else "Recent",
            "recommendation": "Ensure definition updates remain automated."
        }

    except Exception as exc:
        return {
            "status": "UNKNOWN",
            "name": "Microsoft Defender",
            "details": "Could not interpret Defender information.",
            "technical_details": str(exc)
        }


def check_encryption() -> Dict[str, Any]:
    """Inspect device encryption / BitLocker protection status without requiring elevation."""
    command = """
    try {
        Get-BitLockerVolume -ErrorAction Stop |
        Select-Object MountPoint, VolumeStatus, ProtectionStatus |
        ConvertTo-Json
    } catch {
        try {
            $shell = New-Object -ComObject Shell.Application -ErrorAction Stop
            $sysDrive = $env:SystemDrive
            $status = $shell.NameSpace(17).ParseName($sysDrive).ExtendedProperty('System.Volume.BitLockerProtection')
            if ($null -ne $status) {
                [PSCustomObject]@{
                    ShellFallback = $true
                    MountPoint = $sysDrive
                    BitLockerProtection = [int]$status
                } | ConvertTo-Json
            } else {
                Write-Error "BitLocker metadata requires administrator privileges."
            }
        } catch {
            Write-Error $_.Exception.Message
        }
    }
    """
    output, error = run_powershell(command)

    if error:
        return {
            "status": "UNKNOWN",
            "name": "Device Encryption",
            "details": (
                "AEGIS could not inspect BitLocker encryption status without administrator privileges. "
                "Your drive encryption is unverified, not necessarily disabled."
            ),
            "technical_details": error,
            "recommendation": (
                "Check encryption status manually: Settings > Privacy & security > "
                "Device encryption (or BitLocker Drive Encryption in Control Panel)."
            )
        }

    try:
        volumes = json.loads(output)

        if isinstance(volumes, dict) and volumes.get("ShellFallback"):
            # Windows System.Volume.BitLockerProtection codes:
            # 1 = On, 3 = Encrypting, 5 = Suspended/Waiting activation, 0/2/6 = Off/Unencrypted
            code = volumes.get("BitLockerProtection")
            mount = volumes.get("MountPoint", "C:")
            if code in (1, 3):
                return {
                    "status": "SECURE",
                    "name": "Device Encryption",
                    "details": f"BitLocker / Device Encryption is active on system drive {mount}.",
                    "recommendation": "Keep BitLocker recovery keys backed up securely in your Microsoft Account."
                }
            elif code in (0, 2, 5, 6):
                return {
                    "status": "WARNING",
                    "name": "Device Encryption",
                    "details": f"System drive {mount} reported BitLocker protection inactive or suspended (state code {code}).",
                    "recommendation": "Priority MEDIUM: Enable BitLocker or Device Encryption in Windows Settings to protect data at rest."
                }
            return {
                "status": "UNKNOWN",
                "name": "Device Encryption",
                "details": f"Windows reported indeterminate BitLocker property code ({code}) on {mount}.",
                "recommendation": "Verify Device Encryption manually in Windows Settings."
            }

        if isinstance(volumes, dict):
            volumes = [volumes]

        if not volumes:
            return {
                "status": "UNKNOWN",
                "name": "Device Encryption",
                "details": "No supported storage volumes reported BitLocker metadata.",
                "recommendation": "Check if your Windows edition and hardware TPM support BitLocker."
            }

        protected = [v for v in volumes if v.get("ProtectionStatus") == 1]

        if protected:
            mounts = [v.get("MountPoint", "") for v in protected if v.get("MountPoint")]
            return {
                "status": "SECURE",
                "name": "Device Encryption",
                "details": f"Encryption protection is active on: {', '.join(mounts) or 'detected volume(s)'}.",
                "recommendation": "Keep BitLocker recovery keys backed up securely in your Microsoft Account."
            }

        return {
            "status": "WARNING",
            "name": "Device Encryption",
            "details": "No detected volume reported active encryption protection.",
            "recommendation": "Priority MEDIUM: Enable BitLocker or Device Encryption in Windows Settings to protect data at rest."
        }

    except Exception as exc:
        return {
            "status": "UNKNOWN",
            "name": "Device Encryption",
            "details": "Windows returned encryption information in an unexpected format.",
            "technical_details": str(exc)
        }


def check_updates() -> Dict[str, Any]:
    """Inspect recent Windows Update installations and patch recency."""
    command = """
    try {
        $hotfix = Get-HotFix -ErrorAction SilentlyContinue |
            Where-Object { $_.InstalledOn } |
            Sort-Object InstalledOn -Descending |
            Select-Object -First 1
        $regPath = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Install'
        $regLast = $null
        if (Test-Path $regPath) {
            $regLast = (Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue).LastSuccessTime
        }
        [PSCustomObject]@{
            Status = if ($hotfix) { 'OK' } elseif ($regLast) { 'REG_OK' } else { 'Empty' }
            HotFixID = if ($hotfix) { $hotfix.HotFixID } else { $null }
            Description = if ($hotfix) { $hotfix.Description } else { $null }
            InstalledOn = if ($hotfix -and $hotfix.InstalledOn) { $hotfix.InstalledOn.ToString('yyyy-MM-dd') } else { $regLast }
        } | ConvertTo-Json
    } catch {
        Write-Error $_.Exception.Message
    }
    """
    output, error = run_powershell(command)

    if error:
        return {
            "status": "UNKNOWN",
            "name": "Windows Updates",
            "details": "Unable to query Windows Update history directly from current execution context.",
            "technical_details": error,
            "recommendation": "Open Settings > Windows Update and click 'Check for updates' regularly."
        }

    try:
        data = json.loads(output)
        status_flag = data.get("Status")
        hotfix_id = data.get("HotFixID")
        date_str = data.get("InstalledOn")

        if status_flag in ("OK", "REG_OK") and date_str:
            days_old = None
            try:
                parsed_dt = datetime.strptime(str(date_str)[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
                days_old = (datetime.now(timezone.utc) - parsed_dt).days
            except ValueError:
                days_old = None

            label = f"{hotfix_id} on {date_str}" if hotfix_id else f"last successful update on {date_str}"

            if days_old is not None and days_old > 90:
                return {
                    "status": "WARNING",
                    "name": "Windows Updates",
                    "details": f"Latest recorded Windows update ({label}) is {days_old} days old (>90 days).",
                    "recommendation": "Priority HIGH: Open Settings > Windows Update and install pending cumulative security patches."
                }

            return {
                "status": "SECURE",
                "name": "Windows Updates",
                "details": f"Confirmed recent security update installed ({label}).",
                "recommendation": "Keep automatic updates turned on."
            }

        return {
            "status": "UNKNOWN",
            "name": "Windows Updates",
            "details": "No recent update timestamps were accessible from this user session.",
            "recommendation": "Check Windows Update manually in Settings."
        }
    except Exception as exc:
        return {
            "status": "UNKNOWN",
            "name": "Windows Updates",
            "details": "Unable to parse update history.",
            "technical_details": str(exc)
        }


def check_screen_lock() -> Dict[str, Any]:
    """Inspect current user's screen lock and console wake-lock configuration."""
    command = r"""
    try {
        $desktop = Get-ItemProperty -Path 'HKCU:\Control Panel\Desktop' -ErrorAction Stop
        $consoleLock = $null
        try {
            $pwr = powercfg /q SCHEME_CURRENT SUB_NONE CONSOLELOCK 2>$null | Out-String
            if ($pwr -match 'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)') {
                $consoleLock = [Convert]::ToInt32($Matches[1], 16)
            }
        } catch {}
        [PSCustomObject]@{
            ScreenSaverActive = $desktop.ScreenSaverActive
            ScreenSaverIsSecure = $desktop.ScreenSaverIsSecure
            ScreenSaveTimeOut = $desktop.ScreenSaveTimeOut
            ConsoleLockOnWake = $consoleLock
        } | ConvertTo-Json
    } catch {
        Write-Error $_.Exception.Message
    }
    """
    output, error = run_powershell(command)

    if error:
        return {
            "status": "UNKNOWN",
            "name": "Screen Lock",
            "details": "Could not query user desktop lock policies.",
            "technical_details": error,
            "recommendation": "Ensure 'Require sign-in when PC wakes up' is set in Settings > Accounts > Sign-in options."
        }

    try:
        data = json.loads(output)
        active = data.get("ScreenSaverActive")
        secure = data.get("ScreenSaverIsSecure")
        timeout = data.get("ScreenSaveTimeOut")
        console_lock = data.get("ConsoleLockOnWake")

        if str(secure) == "1":
            mins = int(timeout) // 60 if timeout and str(timeout).isdigit() else 10
            return {
                "status": "SECURE",
                "name": "Screen Lock",
                "details": f"Screen lock password protection is configured on timeout (approx {mins} min).",
                "recommendation": "Keep screen lock configured for unattended workstation protection."
            }
        elif console_lock == 1:
            return {
                "status": "SECURE",
                "name": "Screen Lock",
                "details": "Windows sign-in lock on sleep/wake (CONSOLELOCK) is enabled.",
                "recommendation": "Also verify display sleep timeout in Settings > System > Power & battery."
            }
        elif console_lock == 0:
            return {
                "status": "WARNING",
                "name": "Screen Lock",
                "details": "Windows power policy reports password sign-in on wake is disabled (CONSOLELOCK = 0).",
                "recommendation": "Priority MEDIUM: Set 'Require sign-in' to 'Every time' in Settings > Accounts > Sign-in options."
            }
        elif active is not None and str(secure) == "0":
            return {
                "status": "WARNING",
                "name": "Screen Lock",
                "details": "Screen saver is active but password lock on resume is not enforced.",
                "recommendation": "Priority MEDIUM: Enable 'On resume, display logon screen' in Screen Saver Settings."
            }
        else:
            return {
                "status": "UNKNOWN",
                "name": "Screen Lock",
                "details": (
                    "Modern Windows dynamic lock or sleep timeout is managed via sign-in options "
                    "and could not be conclusively verified from registry."
                ),
                "recommendation": "Check Settings > Accounts > Sign-in options > Require sign-in."
            }

    except Exception as exc:
        return {
            "status": "UNKNOWN",
            "name": "Screen Lock",
            "details": "Could not interpret screen lock registry values.",
            "technical_details": str(exc)
        }


def run_windows_scan() -> Dict[str, Dict[str, Any]]:
    """Run all read-only Windows security checks."""
    return {
        "Firewall": check_firewall(),
        "Microsoft Defender": check_defender(),
        "Device Encryption": check_encryption(),
        "Windows Updates": check_updates(),
        "Screen Lock": check_screen_lock()
    }


def summarize_scan(results: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize Windows scan findings without deceptive perfect scores on unknown data."""
    secure = 0
    warnings = 0
    unknown = 0

    findings: List[str] = []
    recommendations: List[str] = []
    structured_findings: List[Dict[str, Any]] = []

    for name, res in results.items():
        status = res.get("status", "UNKNOWN")
        if status == "SECURE":
            secure += 1
        elif status == "WARNING":
            warnings += 1
            detail = res.get("details", "Warning detected")
            rec = res.get("recommendation", f"Review {name} configuration in Windows Settings.")
            findings.append(f"{name}: {detail}")
            recommendations.append(rec)
            structured_findings.append({
                "severity": "HIGH" if name in ("Firewall", "Microsoft Defender", "Windows Updates") else "MEDIUM",
                "title": f"Windows {name}: {detail}",
                "recommendation": rec,
                "is_issue": True
            })
        else:
            unknown += 1
            rec = res.get("recommendation", f"Verify {name} manually in Windows Settings.")
            findings.append(f"{name}: Status UNKNOWN (Unverified due to permissions or environment)")
            recommendations.append(rec)
            structured_findings.append({
                "severity": "LOW",
                "title": f"Windows {name}: Unverified (manual check recommended)",
                "recommendation": rec,
                "is_issue": True
            })

    total = secure + warnings + unknown
    verified = secure + warnings

    if verified == 0:
        score = None
        risk_level = "UNKNOWN"
    else:
        base_score = (secure / verified) * 100
        confidence = verified / total
        calibrated_score = round(base_score * confidence + 50.0 * (1.0 - confidence))
        score = min(max(calibrated_score, 0), 100)
        risk_level = classify_risk(score)

    return {
        "total_checks": total,
        "secure": secure,
        "warnings": warnings,
        "unknown": unknown,
        "verified_checks": verified,
        "confidence_percent": round((verified / total) * 100) if total > 0 else 0,
        "score": score,
        "risk_level": risk_level,
        "findings": findings,
        "recommendations": recommendations,
        "structured_findings": structured_findings,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    }
