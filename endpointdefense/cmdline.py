"""Command-line analysis: encoded/obfuscated PowerShell, living-off-the-land binaries (LOLBins), remote execution,
credential access, persistence and defense evasion. Each match carries a MITRE ATT&CK technique id.

Matching runs on a normalized command line: the cmd.exe caret (c^e^r^t^u^t^i^l), quote-splitting (cert""util)
and en/em dashes (PowerShell accepts them as a parameter prefix) are undone first, so those tricks don't evade it.
Obfuscation that needs real evaluation (environment-variable substrings, string building at runtime) is NOT
undone; see fixtures for the documented misses.
"""
import base64
import re

from .core import Hit, risky_in_text, trunc

PS_NAME = re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b")
# Red-team fix: Windows PowerShell accepts "/" as well as "-" as a parameter prefix ("/enc", "/w hidden").
ENC = re.compile(r"(?i)\s[-/](?:e|ec|en\w*)\s+(?P<b64>[A-Za-z0-9+/=]{16,})")
HIDDEN = re.compile(r"(?i)\s[-/]w(?:in\w*)?\s+(?:hidden|h|1)\b")
BYPASS = re.compile(r"(?i)\s[-/]ex\w*\s+(?:bypass|unrestricted)\b|\s[-/]ep\s+(?:bypass|unrestricted)\b")
IEX = re.compile(r"(?i)(?:\biex\b|invoke-expression)")
# Red-team fix: in Windows PowerShell 5.1, curl and wget are aliases of Invoke-WebRequest.
DOWNLOAD = re.compile(r"(?i)(?:downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|"
                      r"\birm\b|net\.webclient|start-bitstransfer|system\.net\.http|\bcurl\b|\bwget\b)")
OUTFILE_RISKY = re.compile(r"(?i)-outfile\s+\S*\.(?:exe|dll|ps1|bat|vbs|js|hta|msi|scr)\b")
# Red-team fix: IEX can be hidden ("&($ShellId[1]+...)", ".Invoke()", "| &"), so any dynamic invocation counts.
INVOKE = re.compile(r"(?i)&\s*\(|\.invoke\(|\|\s*&|\[scriptblock\]::create")
RUN_AFTER = re.compile(r"(?i)start-process|\binvoke-item\b|\bii\b|&\s*\$|\.exe['\"]?\s*\)?\s*;?\s*$")
B64_CALL = re.compile(r"(?i)frombase64string")
CONCAT = re.compile(r"(?:'[A-Za-z]{1,4}'\s*\+\s*){2,}'[A-Za-z]{1,4}'")

# (rule id, regex, score, ATT&CK, title, advice). Matching is case-insensitive on the normalized command line.
TABLE = [
    # ---- living off the land: download / proxy execution
    # Red-team fixes in this block: either parameter prefix ([-/]), UNC/WebDAV sources, BITS addfile, wmic path alias,
    # XSL stylesheets, url.dll handler, and curl writing an executable or into a user-writable folder.
    ("R02-certutil-download", r"certutil(?:\.exe)?\b.*[-/](?:urlcache|verifyctl)\b.*(?:https?://|\\\\)", 80, "T1105", "certutil used to download a file", "certutil -hashfile is normal; -urlcache with a URL is not."),
    ("R02-certutil-decode", r"certutil(?:\.exe)?\b.*\s[-/]decode\b", 55, "T1140", "certutil used to decode a payload", ""),
    ("R02-bitsadmin", r"bitsadmin(?:\.exe)?\b.*(?:/transfer|/addfile\b.*(?:https?://|\\\\))", 75, "T1197", "BITS job used to download a file", ""),
    ("R02-webdav-fetch", r"\\\\[\w.\-]+@(?:ssl|\d+)\\", 70, "T1105", "file fetched over WebDAV", "WebDAV paths (\\\\host@SSL\\) download over HTTP while looking like a share."),
    ("R02-mshta-remote", r"mshta(?:\.exe)?\s+(?:https?://|vbscript:|javascript:|\\\\)", 85, "T1218.005", "mshta running remote or inline script", ""),
    ("R02-regsvr32-remote", r"regsvr32(?:\.exe)?\b.*(?:[/-]i:\s*(?:https?://|\\\\)|scrobj\.dll)", 85, "T1218.010", "regsvr32 loading a remote scriptlet", ""),
    ("R02-rundll32-script", r"rundll32(?:\.exe)?\b.*(?:javascript:|runhtmlapplication)", 85, "T1218.011", "rundll32 running script content", ""),
    ("R02-rundll32-handler", r"rundll32(?:\.exe)?\b.*(?:url\.dll,\s*(?:fileprotocolhandler|openurl)|shell32\.dll,\s*shellexec_rundll)\b.*(?:https?://|\\\\|\.exe\b)", 70, "T1218.011", "rundll32 launching a URL or program indirectly", ""),
    ("R02-wmic-create", r"wmic(?:\.exe)?\b.*(?:process|win32_process)\s+call\s+create", 70, "T1047", "WMI used to start a process", ""),
    ("R02-wmic-xsl", r"wmic(?:\.exe)?\b.*/format:\s*\S*(?:https?://|\\\\|\.xsl)", 85, "T1220", "WMI running an XSL script", ""),
    ("R02-msiexec-remote", r"msiexec(?:\.exe)?\b.*\s[/-]i\s*(?:https?://|\\\\)", 70, "T1218.007", "msiexec installing from a URL", ""),
    ("R02-curl-binary", r"\b(?:curl|wget)(?:\.exe)?\b.*(?:https?://\S+\.(?:exe|dll|ps1|bat|vbs|js|hta|msi|scr)\b|\s(?:-o|--output)\s+\S*(?:\.(?:exe|dll|scr|bat|ps1)\b|\\users\\public\\|\\appdata\\|\\temp\\))", 60, "T1105", "curl/wget fetching an executable or saving into a user folder", ""),
    ("R02-cmstp", r"cmstp(?:\.exe)?\b.*/s\b.*\.inf", 70, "T1218.003", "cmstp running an INF file", ""),
    # ---- remote execution / lateral movement / enabling remote access
    ("R09-psexec", r"\b(?:psexec(?:64)?|paexec|psexesvc)(?:\.exe)?\b", 85, "T1569.002", "PsExec-style remote execution", "Confirm an administrator ran this."),
    ("R09-wmic-node", r"wmic(?:\.exe)?\b.*\s/node:", 80, "T1047", "WMI command aimed at another machine", ""),
    ("R09-ps-remoting", r"(?:invoke-command|enter-pssession|new-pssession)\b.*-(?:computername|cn|session)\b", 70, "T1021.006", "PowerShell remoting to another machine", ""),
    ("R09-winrs", r"\bwinrs(?:\.exe)?\b.*-r(?:emote)?:", 75, "T1021.006", "winrs remote command", ""),
    ("R09-schtasks-remote", r"schtasks(?:\.exe)?\b.*\s/s\s+\S+", 70, "T1053.005", "scheduled task on another machine", ""),
    ("R09-sc-remote", r"\bsc(?:\.exe)?\s+\\\\[\w.\-]+\s+(?:create|config|start)\b", 70, "T1569.002", "service control on another machine", ""),
    ("R09-admin-share", r"\\\\[\w.\-]+\\(?:admin\$|c\$|ipc\$)", 55, "T1021.002", "Windows admin share access", ""),
    ("R09-tunnel-plink", r"plink(?:\.exe)?\b.*\s-R\s*\d+:", 70, "T1572", "reverse SSH tunnel (plink -R)", ""),
    ("R09-portproxy", r"netsh\b.*interface\s+portproxy\s+add", 65, "T1090", "port forwarding rule added", ""),
    ("R09-enable-rdp", r"(?:reg(?:\.exe)?\s+add\b.*fdenytsconnections.*\s/d\s+0\b|(?:set|new)-itemproperty\b.*fdenytsconnections\b.*-value\s+0\b)", 75, "T1021.001", "Remote Desktop switched on", "Turn it back off unless you did this."),
    ("R09-firewall-remote-port", r"netsh\b.*(?:firewall|advfirewall)\b.*\b(?:3389|5985|5986)\b", 70, "T1562.004", "firewall opened for a remote-access port", ""),
    ("R09-enable-winrm", r"(?:enable-psremoting|winrm\s+quickconfig)", 60, "T1021.006", "WinRM remote management enabled", ""),
    ("R09-user-add", r"(?:\bnet1?(?:\.exe)?\s+user\s+\S+.*\s/add\b|\bnew-localuser\b)", 75, "T1136.001", "local user account created", ""),
    ("R09-admin-add", r"\bnet1?(?:\.exe)?\s+localgroup\s+administrators\s+\S+.*\s/add\b", 75, "T1098", "user added to Administrators", ""),
    # ---- persistence
    ("R10-schtask-script", r"schtasks(?:\.exe)?\b.*/create\b.*(?:powershell|pwsh|cmd(?:\.exe)?\s|mshta|wscript|cscript|rundll32|\\users\\public|\\appdata\\|\\temp\\)", 65, "T1053.005", "scheduled task that runs a script or user-folder program", ""),
    ("R10-schtask", r"schtasks(?:\.exe)?\b.*/create\b", 35, "T1053.005", "scheduled task created", ""),
    # Red-team fixes: persistence and evasion through PowerShell cmdlets, policy registry values and CIM, not only
    # through reg.exe / sc.exe / schtasks.exe / vssadmin.exe.
    ("R10-run-key", r"(?:reg(?:\.exe)?\s+add\b|(?:set|new)-itemproperty\b).*\\currentversion\\run(?:once)?\b", 60, "T1547.001", "Run-key persistence added", ""),
    ("R10-run-key-user-folder", r"(?:reg(?:\.exe)?\s+add\b|(?:set|new)-itemproperty\b).*\\currentversion\\run(?:once)?\b.*(?:\\users\\public\\|\\appdata\\|\\temp\\|\\downloads\\)", 75, "T1547.001", "Run-key persistence for a user-folder program", ""),
    ("R10-ps-schtask", r"register-scheduledtask\b.*(?:-w\w*\s+hidden|\biex\b|invoke-expression|frombase64|\\users\\public\\|\\appdata\\|\\temp\\)", 70, "T1053.005", "scheduled task registered from PowerShell running hidden or user-folder code", ""),
    ("R10-ps-schtask-plain", r"register-scheduledtask\b", 35, "T1053.005", "scheduled task registered from PowerShell", ""),
    ("R10-service-user-folder", r"(?:\bsc(?:\.exe)?\s+create\b.*binpath=?|new-service\b.*-binarypathname)\s*\S*(?:\\users\\public\\|\\appdata\\|\\temp\\|\\downloads\\)", 75, "T1543.003", "new service running a user-folder program", ""),
    ("R10-service-create", r"(?:\bsc(?:\.exe)?\s+create\b.*binpath|\bnew-service\b)", 55, "T1543.003", "new service created", ""),
    # ---- defense evasion / ransomware precursors
    ("R10-defender-off", r"set-mppreference\b.*-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|intrusionpreventionsystem)\b.*(?:\$true|1)", 90, "T1562.001", "Microsoft Defender protection switched off", ""),
    ("R10-defender-policy-off", r"\\windows defender\b.*\bdisable(?:antispyware|antivirus|realtimemonitoring|behaviormonitoring)\b.*(?:/d\s+1\b|-value\s+1\b)", 90, "T1562.001", "Microsoft Defender switched off through policy registry", ""),
    ("R10-defender-exclusion", r"add-mppreference\b.*-exclusion(?:path|process|extension)\b", 80, "T1562.001", "Microsoft Defender exclusion added", ""),
    ("R10-firewall-off", r"(?:netsh\b.*advfirewall\s+set\s+\w+\s+state\s+off|set-netfirewallprofile\b.*-enabled\s+(?:false|\$false|0))", 85, "T1562.004", "Windows firewall switched off", ""),
    ("R10-log-clear", r"(?:wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|clear-eventlog|remove-eventlog)", 85, "T1070.001", "Windows event log cleared", ""),
    ("R10-shadow-delete", r"(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\b.*shadowcopy\s+delete|win32_shadowcopy\b.*(?:remove-ciminstance|remove-wmiobject|\.delete\())", 95, "T1490", "volume shadow copies deleted (ransomware precursor)", ""),
    ("R10-recovery-off", r"bcdedit(?:\.exe)?\b.*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", 90, "T1490", "boot recovery disabled (ransomware precursor)", ""),
    # ---- credential access (red-team fix: comsvcs ordinal can be padded, e.g. #+0000024)
    ("R13-lsass-dump-comsvcs", r"rundll32(?:\.exe)?\b.*comsvcs(?:\.dll)?\b.*(?:minidump|#\+?0*24\b)", 95, "T1003.001", "LSASS memory dump via comsvcs.dll", ""),
    ("R13-procdump-lsass", r"procdump(?:64)?(?:\.exe)?\b.*lsass", 95, "T1003.001", "procdump aimed at LSASS", ""),
    ("R13-reg-save-hive", r"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b", 90, "T1003.002", "credential hive saved to disk", ""),
    ("R13-mimikatz", r"(?:mimikatz|sekurlsa|lsadump)", 95, "T1003", "credential-dumping tool keywords", ""),
    ("R13-ntdsutil", r"ntdsutil(?:\.exe)?\b.*\bifm\b", 90, "T1003.003", "domain database copy", ""),
    # ---- data theft: saved cards, logins, cookies, wallets, credential files (infostealer behaviour)
    ("R20-browser-store", r"(?:\\user data\\|\\firefox\\profiles\\|\\opera software\\)[^|&;]*?(?:login data|web data|cookies|local state|key4\.db|logins\.json|cookies\.sqlite|formhistory\.sqlite)"
                          r"|(?:login data|web data|key4\.db|logins\.json)\b.*\\(?:users\\public|temp|appdata\\local\\temp)\\", 85, "T1555.003",
     "browser password / saved-card / cookie store accessed by another program", "Only the browser itself should open these files. 'Web Data' holds saved cards and autofill."),
    ("R20-crypto-wallet", r"(?:wallet\.dat|\\exodus\\|exodus\.wallet|\\electrum\\wallets|\\atomic\\local storage|\\ethereum\\keystore|nkbihfbeogaeaoehlefnkodbefgpgknn)", 80, "T1005",
     "cryptocurrency wallet files accessed", ""),
    ("R20-credential-files", r"(?:\\microsoft\\credentials\\|\\microsoft\\protect\\|\\microsoft\\vault\\|\\\.ssh\\id_|\\\.aws\\credentials|\\\.git-credentials|filezilla\\(?:recentservers|sitemanager)\.xml|\.kdbx\b.*\\(?:users\\public|temp)\\)", 75, "T1552.001",
     "saved credential files accessed", ""),
    ("R20-password-hunt", r"(?:findstr\b.*\s/s\b.*pass|select-string\b.*-pattern\s+\S*pass(?:word)?|vaultcmd(?:\.exe)?\s+/list)", 60, "T1552.001", "searching files or the vault for passwords", ""),
    # ---- staging and collection of documents
    # FP fix (trap b37): a password alone is not theft; the archive has to land in a staging folder to alert.
    ("R21-stage-archive", r"(?:compress-archive|\b7z[a-z]?(?:\.exe)?\s+a\b|\brar(?:\.exe)?\s+a\b|\btar(?:\.exe)?\s+-?c)\b.*(?:\\users\\public\\\S+\.(?:7z|zip|rar|tar)|\\temp\\\S+\.(?:7z|zip|rar|tar)|\\programdata\\\S+\.(?:7z|zip|rar))", 70, "T1560.001",
     "data archived into a staging folder", "Backups don't usually go to Public/Temp/ProgramData."),
    ("R21-password-archive", r"(?:\b7z[a-z]?(?:\.exe)?\s+a\b|\brar(?:\.exe)?\s+a\b)\b.*\s-h?p\S+", 45, "T1560.001", "password-protected archive created", "Fine for your own files; review if unexpected."),
    # FP fix (trap b39): a sweep needs several document types or a copy/archive/move step, not just any pipe.
    ("R21-doc-sweep", r"(?:get-childitem|\bgci\b|\bdir\b|\bls\b)\b.*(?:-r(?:ecurse)?\b|/s\b).*(?:\*\.(?:docx?|xlsx?|pdf|kdbx|pst|txt)\b.*\*\.(?:docx?|xlsx?|pdf|kdbx|pst|txt)\b|\*\.(?:docx?|xlsx?|pdf|kdbx|pst)\b.*\b(?:copy-item|compress-archive|move-item|cpi|xcopy|robocopy)\b)", 65, "T1005",
     "recursive sweep for documents", ""),
    ("R21-stage-copy", r"(?:robocopy|xcopy|copy-item)\b.*\\(?:documents|desktop|pictures)\b.*\\(?:users\\public|temp|programdata)\\", 65, "T1074.001", "user documents copied into a staging folder", ""),
    # ---- exfiltration
    ("R22-exfil-service", r"(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|transfer\.sh|file\.io\b|webhook\.site|pastebin\.com|gofile\.io|0x0\.st|temp\.sh|anonfiles|pipedream\.net)", 80, "T1567",
     "data sent to a webhook, chat bot or anonymous file host", ""),
    ("R22-exfil-tool", r"\b(?:rclone|megacmd|mega-put|winscp)(?:\.exe)?\b.*\b(?:copy|sync|put|move)\b", 75, "T1567.002", "bulk upload tool moving files to cloud storage", ""),
    ("R22-upload", r"(?:\bcurl(?:\.exe)?\b.*(?:\s-T\s|--upload-file|\s-F\s+\S*=@|--data-binary\s+@)|\b(?:invoke-webrequest|iwr|invoke-restmethod|irm)\b.*-method\s+(?:post|put)\b.*-infile|\.uploadfile\(|\.uploaddata\()", 50, "T1048",
     "file upload from the command line", "Review where the file went."),
    ("R22-ftp-script", r"\bftp(?:\.exe)?\s+-s:", 65, "T1048.003", "scripted FTP transfer", ""),
    # ---- input / screen capture
    ("R23-keylogger-api", r"(?:getasynckeystate|setwindowshookex|getkeyboardstate)", 85, "T1056.001", "keylogging API used from a script", ""),
    ("R23-screen-capture", r"copyfromscreen", 60, "T1113", "screen captured from a script", ""),
    # ---- obfuscated addresses
    ("R24-numeric-ip-url", r"https?://(?:\d{8,10}|0x[0-9a-f]{6,8}|0[0-7]{2,3}\.\d)(?:[:/]|$)", 65, "T1027", "URL with a decimal, hex or octal-encoded IP address", ""),
]
COMPILED = [(r, re.compile(p, re.I), s, a, t, adv) for r, p, s, a, t, adv in TABLE]


def normalize(cmd):
    c = re.sub(r"[\u2013\u2014\u2015]", "-", cmd or "")  # en/em/horizontal-bar dash
    return c.replace("^", "").replace('"', "")


def decode_ps(b64):
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
        txt = raw.decode("utf-16-le", "ignore")
        return txt if txt and sum(c.isprintable() for c in txt) / len(txt) > 0.9 else None
    except Exception:
        return None


def _powershell(c):
    if not PS_NAME.search(c):
        return []
    hits, base, ev = [], 0, []
    enc = ENC.search(c)
    decoded = decode_ps(enc.group("b64")) if enc else None
    if enc:
        base = 55
        ev.append("encoded command" + (f" decodes to: {trunc(decoded, 90)}" if decoded else ""))
        if decoded and (IEX.search(decoded) or DOWNLOAD.search(decoded)):
            base = 85
            ev.append("decoded payload contains a download or execute call")
    if (IEX.search(c) or INVOKE.search(c)) and DOWNLOAD.search(c):
        base = max(base, 85)
        ev.append("download cradle (web download + execution)")
    elif DOWNLOAD.search(c) and RUN_AFTER.search(c):
        base = max(base, 75)
        ev.append("downloads a file and runs it")
    elif OUTFILE_RISKY.search(c) and DOWNLOAD.search(c):
        base = max(base, 60)
        ev.append("downloads an executable or script to disk")
    elif DOWNLOAD.search(c):
        base = max(base, 30)
        ev.append("web download call")
    if B64_CALL.search(c):
        dyn = INVOKE.search(c) or IEX.search(c)
        base = max(base, 75 if dyn else 40)
        ev.append("FromBase64String" + (" executed as code" if dyn else ""))
    if CONCAT.search(c) or c.count("`") >= 4:
        base = max(base, 40)
        ev.append("string-splitting obfuscation")
    bonus = (20 if HIDDEN.search(c) else 0) + (10 if BYPASS.search(c) else 0)
    if HIDDEN.search(c):
        ev.append("hidden window")
    if BYPASS.search(c):
        ev.append("execution policy bypass")
    score = min(95, base + bonus) if base else bonus
    if score >= 25:
        hits.append(Hit("R01-powershell", "Suspicious PowerShell command line", score, "T1059.001", "; ".join(ev),
                        "Decode and review; legitimate admin scripts rarely hide the window or encode commands."))
    return hits


def analyze(cmd):
    """Returns the best Hit per ATT&CK technique for one command line."""
    c = normalize(cmd)
    hits = _powershell(c)
    for rule, rx, score, attack, title, advice in COMPILED:
        m = rx.search(c)
        if m:
            hits.append(Hit(rule, title, score, attack, trunc(m.group(0), 120), advice))
    best = {}
    for h in hits:
        if h.attack not in best or h.score > best[h.attack].score:
            best[h.attack] = h
    return sorted(best.values(), key=lambda h: -h.score)


def risky_location(cmd):
    return risky_in_text(cmd)
