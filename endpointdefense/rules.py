"""Structural detection rules over a snapshot: {"processes": [...], "connections": [...], "autoruns": [...]}.

process:    pid, ppid, name, path, cmdline, sig ("Valid"/"NotSigned"/...; None = not collected), publisher, orig
connection: pid, state, laddr, lport, raddr, rport
autorun:    kind, name, command
Every rule returns Findings tagged with a MITRE ATT&CK technique id. Command-line content is in cmdline.py.
"""
from collections import defaultdict

from . import cmdline
from .core import Finding, is_external, risky_in_text, risky_path, trunc

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe"}
READERS = {"acrord32.exe", "acrobat.exe", "foxitreader.exe", "foxitpdfreader.exe", "sumatrapdf.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe", "vivaldi.exe"}
SHELLISH = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
            "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe", "msiexec.exe", "schtasks.exe"}
SCRIPTY = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"}
REVSHELL = {"cmd.exe": 85, "nc.exe": 90, "ncat.exe": 90, "netcat.exe": 90, "socat.exe": 85, "powershell.exe": 70,
            "pwsh.exe": 70, "wscript.exe": 80, "cscript.exe": 80, "mshta.exe": 85, "rundll32.exe": 80, "regsvr32.exe": 85}
NEVER_NETWORK = {"notepad.exe", "calc.exe", "mspaint.exe", "write.exe", "charmap.exe", "winver.exe"}
LOLBIN_ORIGINALS = {"certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "wmic.exe", "psexec.c"}
SYSDIR = ("\\windows\\system32\\", "\\windows\\syswow64\\")
SYSTEM_BINS = {  # name -> folders it may legitimately run from
    "svchost.exe": SYSDIR[:1], "lsass.exe": SYSDIR[:1], "csrss.exe": SYSDIR[:1], "winlogon.exe": SYSDIR[:1],
    "services.exe": SYSDIR[:1], "smss.exe": SYSDIR[:1], "wininit.exe": SYSDIR[:1], "spoolsv.exe": SYSDIR[:1],
    "taskhostw.exe": SYSDIR[:1], "conhost.exe": SYSDIR, "dllhost.exe": SYSDIR, "rundll32.exe": SYSDIR,
    "regsvr32.exe": SYSDIR, "cmd.exe": SYSDIR, "wscript.exe": SYSDIR, "cscript.exe": SYSDIR, "mshta.exe": SYSDIR,
    "certutil.exe": SYSDIR, "bitsadmin.exe": SYSDIR, "wmic.exe": SYSDIR + ("\\windows\\system32\\wbem\\",),
    "powershell.exe": ("\\windowspowershell\\",), "explorer.exe": ("\\windows\\explorer.exe",),
}
LOOKALIKE_OK = {"taskhost", "taskhostex", "lsm"}
REMOTE_TOOLS = {
    "anydesk": "AnyDesk", "teamviewer": "TeamViewer", "ultraviewer": "UltraViewer", "rustdesk": "RustDesk",
    "screenconnect": "ConnectWise ScreenConnect", "connectwisecontrol": "ConnectWise Control", "splashtop": "Splashtop",
    "supremo": "Supremo", "ammyy": "Ammyy Admin", "radmin": "Radmin", "winvnc": "VNC server", "tightvnc": "TightVNC",
    "tvnserver": "TightVNC server", "ultravnc": "UltraVNC", "client32": "NetSupport client", "logmein": "LogMeIn",
    "dwagent": "DWService", "meshagent": "MeshCentral agent", "ateraagent": "Atera", "ngrok": "ngrok tunnel",
    "chisel": "chisel tunnel", "frpc": "frp tunnel", "cloudflared": "Cloudflare tunnel", "rutserv": "Remote Utilities host",
    "zohoassist": "Zoho Assist",
}
BUILTIN_REMOTE = {"msra.exe": "Windows Remote Assistance", "quickassist.exe": "Quick Assist"}
# Red-team fix: outbound connections to Tor relay/SOCKS ports or classic backdoor ports from programs that aren't
# browsers. (A signed program was invisible before.)
C2_PORTS = {9001: "Tor relay", 9030: "Tor directory", 9050: "Tor SOCKS", 9150: "Tor Browser SOCKS", 4444: "Metasploit default",
            1337: "backdoor", 31337: "backdoor", 6667: "IRC", 6697: "IRC (TLS)", 5555: "ADB / backdoor"}
RISKY_PORTS = {3389: ("RDP", 45), 5985: ("WinRM", 45), 5986: ("WinRM (TLS)", 45), 23: ("Telnet", 45), 5900: ("VNC", 45),
               22: ("SSH", 30), 445: ("SMB", 25), 139: ("NetBIOS", 25), 135: ("RPC", 20)}


def F(rule, title, score, attack, p, evidence="", advice=""):
    return Finding(rule, title, score, attack, p.get("name", "?") if p else "?", p.get("pid") if p else None,
                   trunc(evidence), advice)


def _stem(name):
    return name.lower().rsplit(".", 1)[0]


def _leet(s):
    return s.translate(str.maketrans("0134", "oiea"))


def _dist1(a, b):
    """True if the strings differ by at most one edit (insert, delete, substitute, or swap of two neighbours:
    'scvhost' vs 'svchost' is one swap, which plain edit distance counts as two)."""
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]:
            return True
    i = j = edits = 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1; j += 1
            continue
        edits += 1
        if edits > 1:
            return False
        if len(a) > len(b):
            i += 1
        elif len(a) < len(b):
            j += 1
        else:
            i += 1; j += 1
    return edits + (len(a) - i) + (len(b) - j) <= 1


def rule_cmdlines(procs):
    out = []
    for p in procs:
        for h in cmdline.analyze(p.get("cmdline")):
            out.append(F(h.rule, h.title, h.score, h.attack, p, h.evidence, h.advice))
        name = p["name"].lower()
        loc = risky_in_text(p.get("cmdline", "")) if name in SCRIPTY else None
        if loc and not risky_path(p.get("path")):
            # Windows Script Host / mshta running a script out of Temp or Downloads is the classic email-attachment
            # infection; cmd/PowerShell running scripts from Downloads is common developer behaviour, so it scores lower.
            wsh = name in {"wscript.exe", "cscript.exe", "mshta.exe"}
            out.append(F("R15-interpreter-user-folder", "Script host running content from a user-writable folder", 70 if wsh else 45,
                         "T1059.005" if wsh else "T1059", p, f"{loc}: {p.get('cmdline', '')}", "Check where the script came from."))
    return out


def rule_parents(procs, by_pid):
    out = []
    for p in procs:
        name, par = p["name"].lower(), by_pid.get(p.get("ppid"))
        pn = par["name"].lower() if par else ""
        if pn in OFFICE and name in SHELLISH:
            out.append(F("R03-office-child", f"{par['name']} started {p['name']}", 85, "T1566.001", p, p.get("cmdline", ""),
                         "Office apps spawning shells is the classic macro-malware pattern."))
        elif pn in READERS and name in SCRIPTY:
            out.append(F("R03-reader-child", f"{par['name']} started {p['name']}", 75, "T1204.002", p, p.get("cmdline", "")))
        elif pn in BROWSERS and name in {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}:
            out.append(F("R03-browser-child", f"{par['name']} started {p['name']}", 60, "T1189", p, p.get("cmdline", "")))
        elif pn == "wmiprvse.exe" and name in {"cmd.exe", "powershell.exe", "pwsh.exe"}:
            out.append(F("R03-wmi-remote-exec", f"WMI provider started {p['name']}", 80, "T1047", p, p.get("cmdline", ""),
                         "Typical of remote WMI execution."))
        elif pn == "wsmprovhost.exe":
            out.append(F("R03-winrm-remote-exec", f"WinRM host started {p['name']}", 85, "T1021.006", p, p.get("cmdline", ""),
                         "A remote PowerShell session is running commands here."))
        elif pn == "psexesvc.exe" or name == "psexesvc.exe":
            out.append(F("R03-psexec-service", "PsExec service activity", 85, "T1569.002", p, p.get("cmdline", "")))
        elif pn == "services.exe" and name in {"cmd.exe", "powershell.exe", "pwsh.exe"}:
            out.append(F("R03-service-shell", f"A service started {p['name']}", 55, "T1569.002", p, p.get("cmdline", ""),
                         "PsExec and similar tools run commands this way; some backup jobs do too."))
        elif pn == "sshd.exe" and name in SHELLISH:
            out.append(F("R03-sshd-shell", f"OpenSSH session started {p['name']}", 35, "T1021.004", p, p.get("cmdline", ""),
                         "Informational: someone is logged in over SSH."))
    return out


def rule_paths_and_names(procs):
    out = []
    for p in procs:
        name, path = p["name"].lower(), norm_path(p.get("path"))
        loc = risky_path(path)
        if loc and p.get("sig") != "Valid":
            out.append(F("R04-user-folder-unsigned", f"Unsigned program running from {loc}", 50, "T1204.002", p, p.get("path", ""),
                         "Legitimate installers rarely run from here unsigned."))
        if path and name in SYSTEM_BINS and not any(f in path for f in SYSTEM_BINS[name]):
            out.append(F("R05-masquerade-path", f"{p['name']} running from the wrong folder", 80, "T1036.005", p, p.get("path", ""),
                         "A real Windows binary doesn't live here."))
        stem = _stem(p["name"])
        if len(stem) >= 5 and stem not in LOOKALIKE_OK:
            for real in SYSTEM_BINS:
                rs = _stem(real)
                if stem != rs and (_leet(stem) == rs or _dist1(_leet(stem), rs)) and name not in SYSTEM_BINS:
                    out.append(F("R05-lookalike-name", f"{p['name']} imitates {real}", 75, "T1036.005", p, p.get("path", "")))
                    break
        orig = (p.get("orig") or "").lower()
        if orig in LOLBIN_ORIGINALS and name != orig:
            out.append(F("R14-renamed-lolbin", f"{p['name']} is really {orig}", 70, "T1036.003", p, f"original name {orig}",
                         "Renaming a system tool is used to dodge name-based rules."))
        # Red-team fix: a renamed remote-access tool keeps its PE original name and signer, so check those too.
        ident = f"{stem} {_stem(p.get('orig') or '')} {(p.get('publisher') or '').lower()}"
        key = next((k for k in REMOTE_TOOLS if k in ident), None)
        if key and REMOTE_TOOLS[key].lower().split()[0] not in stem and key not in stem:
            out.append(F("R06-renamed-remote-tool", f"{p['name']} is really {REMOTE_TOOLS[key]}", 80, "T1036.003", p,
                         f"original name {p.get('orig')}", "A remote-access tool under another name is a strong compromise signal."))
        if key or name in BUILTIN_REMOTE:
            label = REMOTE_TOOLS.get(key) or BUILTIN_REMOTE[name]
            score = 30 if name in BUILTIN_REMOTE else 45
            if loc:
                score += 30
            if p.get("sig") not in ("Valid", None) and name not in BUILTIN_REMOTE:
                score += 15
            out.append(F("R06-remote-access-tool", f"Remote-access software running: {label}", min(score, 95), "T1219", p,
                         p.get("path", ""), "Confirm you or your IT team installed and started this."))
    return out


def norm_path(p):
    return (p or "").lower().replace("/", "\\")


def rule_network(procs, conns):
    by_pid = {p["pid"]: p for p in procs}
    out, seen = [], set()
    ext = defaultdict(list)
    for c in conns:
        if c.get("state", "").lower() == "established" and is_external(c.get("raddr")) and c["pid"] in by_pid:
            ext[c["pid"]].append(c)
    for pid, cs in ext.items():
        p, name = by_pid[pid], by_pid[pid]["name"].lower()
        remote = f"{cs[0]['raddr']}:{cs[0]['rport']}"
        if name in REVSHELL:
            out.append(F("R07-shell-network", f"{p['name']} has an outside connection", REVSHELL[name], "T1059", p, remote,
                         "Shells and script hosts talking to the internet match reverse-shell behaviour."))
        elif name in NEVER_NETWORK:
            out.append(F("R16-unexpected-network", f"{p['name']} connected to the internet", 70, "T1055", p, remote,
                         "This program has no reason to use the network; possible injected code."))
        elif p.get("sig") != "Valid" and risky_path(p.get("path")):
            out.append(F("R11-unsigned-user-folder-network", "Unsigned user-folder program talking to the internet", 75, "T1071", p,
                         f"{p.get('path', '')} -> {remote}"))
        odd = [c for c in cs if int(c.get("rport") or 0) in C2_PORTS]
        if odd and name not in BROWSERS:
            c0 = odd[0]
            tor = int(c0["rport"]) in (9001, 9030, 9050, 9150)
            out.append(F("R25-c2-port", f"{p['name']} connected out on a {C2_PORTS[int(c0['rport'])]} port", 65,
                         "T1090.003" if tor else "T1571", p, f"{c0['raddr']}:{c0['rport']}"))
    for c in conns:
        if c.get("state", "").lower() != "listen" or c["pid"] not in by_pid:
            continue
        if c.get("laddr") not in ("0.0.0.0", "::"):
            continue
        p, port = by_pid[c["pid"]], int(c["lport"])
        key = (c["pid"], port)
        if key in seen:
            continue
        seen.add(key)
        if risky_path(p.get("path")) and p.get("sig") != "Valid":
            out.append(F("R08-listener-user-folder", f"Unsigned user-folder program listening on all interfaces :{port}", 65, "T1571",
                         p, p.get("path", ""), "Something you didn't install is accepting connections."))
        elif port in RISKY_PORTS:
            label, score = RISKY_PORTS[port]
            out.append(F("R08-exposed-remote-service", f"{label} listening on all interfaces (:{port})", score, "T1021", p, p.get("path", ""),
                         "Fine if intended; otherwise block it at the firewall."))
    return out


def rule_autoruns(autoruns):
    out = []
    for a in autoruns:
        pseudo = {"name": f"autorun:{a['name']}", "pid": None}
        for h in cmdline.analyze(a.get("command")):
            out.append(F(h.rule, f"Startup entry: {h.title}", min(95, h.score + 10), "T1547.001", pseudo, a["command"], h.advice))
        loc = risky_in_text(a.get("command", "")) or risky_path(a.get("command", "").split('"')[1] if '"' in a.get("command", "") else a.get("command", ""))
        if loc:
            out.append(F("R12-autorun-user-folder", f"Startup entry runs from {loc}", 55, "T1547.001", pseudo, a["command"],
                         f"{a['kind']}: check whether you added this."))
    return out


def analyze_snapshot(snap, exclude_pids=()):
    procs = [p for p in snap["processes"] if p["pid"] not in set(exclude_pids)]
    by_pid = {p["pid"]: p for p in snap["processes"]}
    out = []
    out += rule_cmdlines(procs)
    out += rule_parents(procs, by_pid)
    out += rule_paths_and_names(procs)
    out += rule_network(procs, snap.get("connections", []))
    out += rule_autoruns(snap.get("autoruns", []))
    uniq = {}
    for f in out:
        k = (f.rule, f.pid, f.name, f.evidence)
        if k not in uniq or f.score > uniq[k].score:
            uniq[k] = f
    return sorted(uniq.values(), key=lambda f: -f.score)


def triage(findings):
    """One line per process: the top score plus a small bump for each extra independent rule."""
    g = defaultdict(list)
    for f in findings:
        g[(f.pid, f.name)].append(f)
    rows = []
    for (pid, name), fs in g.items():
        rules = {f.rule for f in fs}
        score = min(100, max(f.score for f in fs) + 5 * (len(rules) - 1))
        rows.append({"pid": pid, "name": name, "score": score, "findings": sorted(fs, key=lambda f: -f.score)})
    return sorted(rows, key=lambda r: -r["score"])
