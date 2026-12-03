"""Read-only security posture audit, plus a generated hardening script that the USER reviews and runs.
This module never changes a setting itself.

ASR rule GUIDs below were copied from Microsoft's "Attack surface reduction rules reference"
(learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference, page dated 2026-09-09).
The generated script turns them on in AUDIT mode only, so nothing is blocked until you've reviewed the events.
"""
import json
import time

from .core import run_ps

ASR = {
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "Block executable content from email client and webmail",
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Block all Office applications from creating child processes",
    "3b576869-a4ec-4529-8536-b80a7769e899": "Block Office applications from creating executable content",
    "d3e037e1-3eb8-44c8-a917-57927947596d": "Block JavaScript or VBScript from launching downloaded executable content",
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc": "Block execution of potentially obfuscated scripts",
    "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b": "Block Win32 API calls from Office macros",
    "01443614-cd74-433a-b99e-2ecdc07bfc25": "Block executable files from running unless they meet a prevalence, age, or trusted list criterion",
    "d1e49aac-8f56-4280-b9ba-993a6d77406c": "Block process creations originating from PSExec and WMI commands",
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "Block credential stealing from the Windows local security authority subsystem",
    "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4": "Block untrusted and unsigned processes that run from USB",
    "c1db55ab-c21a-4637-bb3f-a12568109d35": "Use advanced protection against ransomware",
    "56a863a9-875e-4185-98a7-b882c64b5ce5": "Block abuse of exploited vulnerable signed drivers",
}

AUDIT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
function RV($p, $n) { try { (Get-ItemProperty -LiteralPath $p -Name $n -ErrorAction Stop).$n } catch { $null } }
$o = @{}
$m = Get-MpComputerStatus
if ($m) { $o.defender = @{ rt=$m.RealTimeProtectionEnabled; av=$m.AntivirusEnabled; tamper=$m.IsTamperProtected; behavior=$m.BehaviorMonitorEnabled; sigage=$m.AntivirusSignatureAge } }
$p = Get-MpPreference
if ($p) { $o.asr_ids = @($p.AttackSurfaceReductionRules_Ids); $o.asr_actions = @($p.AttackSurfaceReductionRules_Actions); $o.netprot = [int]$p.EnableNetworkProtection; $o.pua = [int]$p.PUAProtection; $o.exclusions = @($p.ExclusionPath) }
$o.rdp_deny = RV 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$o.remote_assist = RV 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
$o.hide_ext = RV 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'HideFileExt'
$o.smartscreen = RV 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
$o.scriptblock = RV 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
$o.wsh = RV 'HKCU:\Software\Microsoft\Windows Script Host\Settings' 'Enabled'
$o.uac = RV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
$s = Get-Service WinRM; if ($s) { $o.winrm = [string]$s.Status }
$s = Get-Service TermService; if ($s) { $o.rdp_service = [string]$s.Status }
$o.firewall = @(Get-NetFirewallProfile | ForEach-Object { @{ name=[string]$_.Name; enabled=[string]$_.Enabled } })
$smb = Get-SmbServerConfiguration; if ($smb) { $o.smb1 = [bool]$smb.EnableSMB1Protocol }
$o | ConvertTo-Json -Depth 4 -Compress
"""


def collect():
    return json.loads(run_ps(AUDIT, 120))


def checks(raw):
    """Returns (name, status, detail, fix_command_or_None). status: ok | warn | unknown."""
    out = []
    d = raw.get("defender")

    def add(name, status, detail, fix=None):
        out.append({"check": name, "status": status, "detail": detail, "fix": fix})

    if d is None:
        add("Defender status", "unknown", "could not read (third-party antivirus, or needs admin)")
    else:
        add("Defender real-time protection", "ok" if d.get("rt") else "warn", str(d.get("rt")), None if d.get("rt") else "Set-MpPreference -DisableRealtimeMonitoring $false")
        add("Defender behavior monitoring", "ok" if d.get("behavior") else "warn", str(d.get("behavior")), None if d.get("behavior") else "Set-MpPreference -DisableBehaviorMonitoring $false")
        add("Tamper protection", "ok" if d.get("tamper") else "warn", str(d.get("tamper")), None if d.get("tamper") else "# Turn on in Windows Security > Virus & threat protection > Manage settings (can't be set from a script)")
        age = d.get("sigage")
        add("Antivirus signatures up to date", "ok" if age is not None and age <= 3 else "warn", f"{age} day(s) old", None if age is not None and age <= 3 else "Update-MpSignature")
    ids = [i.lower() for i in (raw.get("asr_ids") or []) if i]  # PowerShell returns [null] when no rules are set
    acts = [a for a in (raw.get("asr_actions") or []) if a is not None]
    on = {i: a for i, a in zip(ids, acts)}
    missing = [g for g in ASR if g not in on]
    add("Attack surface reduction rules", "ok" if not missing else "warn", f"{len(ASR) - len(missing)}/{len(ASR)} recommended rules configured",
        "\n".join(f"Add-MpPreference -AttackSurfaceReductionRules_Ids {g} -AttackSurfaceReductionRules_Actions AuditMode  # {ASR[g]}" for g in missing) or None)
    np = raw.get("netprot")
    add("Network protection (blocks known-bad domains)", "ok" if np == 1 else "warn", {0: "off", 1: "on", 2: "audit"}.get(np, "unknown"),
        None if np == 1 else "Set-MpPreference -EnableNetworkProtection AuditMode")
    add("Potentially unwanted app blocking", "ok" if raw.get("pua") == 1 else "warn", str(raw.get("pua")), None if raw.get("pua") == 1 else "Set-MpPreference -PUAProtection Enabled")
    ex = raw.get("exclusions") or []
    risky_ex = [e for e in ex if e and any(k in e.lower() for k in ("\\users\\public", "\\temp", "\\downloads", "\\appdata"))]
    add("Defender exclusions in user folders", "warn" if risky_ex else "ok", ", ".join(risky_ex) or "none (or not readable without admin)",
        "\n".join(f"Remove-MpPreference -ExclusionPath '{e}'" for e in risky_ex) or None)
    rdp_on = raw.get("rdp_deny") == 0
    add("Remote Desktop", "warn" if rdp_on else "ok", "enabled" if rdp_on else "disabled",
        "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1  # only if you don't use RDP" if rdp_on else None)
    ra = raw.get("remote_assist") == 1
    add("Remote Assistance", "warn" if ra else "ok", "allowed" if ra else "off",
        "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Remote Assistance' -Name fAllowToGetHelp -Value 0" if ra else None)
    winrm = raw.get("winrm")
    add("WinRM (remote PowerShell) service", "warn" if winrm == "Running" else "ok", str(winrm),
        "Stop-Service WinRM; Set-Service WinRM -StartupType Disabled  # only if you don't use remote management" if winrm == "Running" else None)
    hide = raw.get("hide_ext")
    add("File extensions visible in Explorer", "ok" if hide == 0 else "warn", "hidden" if hide != 0 else "visible",
        None if hide == 0 else "Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name HideFileExt -Value 0  # makes invoice.pdf.exe visible")
    wsh = raw.get("wsh")
    add("Windows Script Host (.vbs/.js double-click)", "ok" if wsh == 0 else "warn", "disabled" if wsh == 0 else "enabled",
        None if wsh == 0 else "New-Item 'HKCU:\\Software\\Microsoft\\Windows Script Host\\Settings' -Force | Out-Null; Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows Script Host\\Settings' -Name Enabled -Value 0")
    sb = raw.get("scriptblock") == 1
    add("PowerShell script block logging", "ok" if sb else "warn", "on" if sb else "off",
        None if sb else "New-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Force | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging' -Name EnableScriptBlockLogging -Value 1  # admin")
    add("User Account Control", "ok" if raw.get("uac") != 0 else "warn", "on" if raw.get("uac") != 0 else "off",
        None if raw.get("uac") != 0 else "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1  # admin, reboot")
    fw = raw.get("firewall") or []
    off = [f["name"] for f in (fw if isinstance(fw, list) else [fw]) if str(f.get("enabled")).lower() not in ("true", "1")]
    add("Windows Firewall profiles", "warn" if off else ("ok" if fw else "unknown"), ", ".join(off) + " off" if off else "all on" if fw else "unreadable",
        f"Set-NetFirewallProfile -Profile {','.join(off)} -Enabled True" if off else None)
    smb1 = raw.get("smb1")
    add("SMBv1 (legacy file sharing)", "warn" if smb1 else ("ok" if smb1 is False else "unknown"), str(smb1) if smb1 is not None else "needs admin to read",
        "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force  # admin" if smb1 else None)
    return out


def script(results):
    L = ["# Hardening recommendations, GENERATED for review. Nothing here has been run.",
         f"# Created {time.strftime('%Y-%m-%d %H:%M')} by endpointdefense. Every command is commented out:",
         "# read it, remove the leading '# ' from the lines you want, then run in an elevated PowerShell.",
         "# ASR rules are added in AuditMode: check Event Viewer > Microsoft-Windows-Windows Defender/Operational",
         "# (event 1122 = audited) for a week before switching any rule to Enabled.", ""]
    for r in results:
        if r["fix"]:
            L.append(f"# --- {r['check']}: {r['detail']}")
            L += [f"# {line}" for line in r["fix"].splitlines()]
            L.append("")
    return "\n".join(L)
