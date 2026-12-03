"""Shared types and helpers."""
import ipaddress
from dataclasses import asdict, dataclass


def severity(score):
    return "critical" if score >= 90 else "high" if score >= 70 else "medium" if score >= 40 else "low"


@dataclass
class Hit:
    """A match inside one command line."""
    rule: str
    title: str
    score: int
    attack: str      # MITRE ATT&CK technique id
    evidence: str
    advice: str = ""


@dataclass
class Finding:
    rule: str
    title: str
    score: int
    attack: str
    name: str            # process name, or "autorun:<name>"
    pid: int = None
    evidence: str = ""
    advice: str = ""

    @property
    def severity(self):
        return severity(self.score)

    def to_dict(self):
        d = asdict(self)
        d["severity"] = self.severity
        return d


# Folders an ordinary user (or malware running as them) can write to. Legit software lives here too, which is
# why a risky path alone is only a medium signal and a valid signature removes it.
RISKY_FRAGMENTS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\", "\\users\\public\\",
                   "\\$recycle.bin\\", "\\appdata\\roaming\\", "\\desktop\\")
PROGRAMDATA_OK = ("\\microsoft\\", "\\package cache\\", "\\chocolatey\\", "\\docker", "\\nvidia", "\\packages\\")


def norm(p):
    return (p or "").lower().replace("/", "\\")


def risky_path(path):
    p = norm(path)
    if not p:
        return None
    for frag in RISKY_FRAGMENTS:
        if frag in p:
            return frag.strip("\\")
    if "\\programdata\\" in p and not any(ok in p for ok in PROGRAMDATA_OK):
        return "programdata"
    return None


def risky_in_text(text):
    t = norm(text)
    return next((f.strip("\\") for f in RISKY_FRAGMENTS[:5] if f in t), None)


# Explicit internal ranges. Python's is_private also covers documentation and other special-purpose ranges, so a
# connection to e.g. 198.51.100.9 counted as "internal" and every network rule stayed silent (found in eval).
INTERNAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/8",
    "255.255.255.255/32", "::1/128", "::/128", "fe80::/10", "fc00::/7", "ff00::/8")]


def is_external(addr):
    try:
        ip = ipaddress.ip_address((addr or "").split("%")[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:  # ::ffff:203.0.113.5 is an IPv4 peer in IPv6 clothing
        ip = ip.ipv4_mapped
    return not any(ip in n for n in INTERNAL if n.version == ip.version)


def run_ps(script, timeout=240):
    """Run a PowerShell script and return its stdout text. Windows PowerShell 5.1 silently drops multi-line blocks fed
    through stdin (-Command -), so the script goes to a temp .ps1 run with -File. '-ExecutionPolicy Bypass' applies to
    this one process only; the machine's policy is untouched. The temp file is deleted afterwards."""
    import os
    import subprocess
    import tempfile
    fd, path = tempfile.mkstemp(prefix="endpointdefense_", suffix=".ps1")
    try:
        with os.fdopen(fd, "w", encoding="utf-8-sig") as f:
            f.write(script)
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path],
                           capture_output=True, timeout=timeout)
    finally:
        os.remove(path)
    out = r.stdout.decode("utf-8-sig", "replace").strip()
    if not out:
        raise RuntimeError("PowerShell returned nothing: " + r.stderr.decode("utf-8", "replace")[:400])
    return out


def trunc(s, n=150):
    s = " ".join((s or "").split())
    return s if len(s) <= n else s[:n - 3] + "..."
