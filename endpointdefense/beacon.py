"""Watch outbound connections over time and spot beaconing: a program reconnecting to the same outside address at
a steady rhythm (how most remote-access trojans check in), plus new external peers that appear mid-watch.
"""
import json
import statistics
from collections import defaultdict

from .core import Finding, is_external, run_ps

WATCH = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$out = New-Object System.Collections.ArrayList
for ($i = 0; $i -lt __N__; $i++) {
  $t = [DateTimeOffset]::Now.ToUnixTimeMilliseconds()
  Get-NetTCPConnection -State Established | ForEach-Object { [void]$out.Add(@{ t=$t; pid=[int]$_.OwningProcess; raddr=$_.RemoteAddress; rport=[int]$_.RemotePort; lport=[int]$_.LocalPort }) }
  Start-Sleep -Milliseconds __MS__
}
$names = @{}; Get-Process | ForEach-Object { $names[[string]$_.Id] = $_.ProcessName }
@{ samples=@($out); names=$names } | ConvertTo-Json -Depth 4 -Compress
"""


def collect(seconds=60, interval=2.0):
    n = max(2, int(seconds / interval))
    script = WATCH.replace("__N__", str(n)).replace("__MS__", str(int(interval * 1000)))
    data = json.loads(run_ps(script, seconds + 120))
    s = data.get("samples") or []
    return (s if isinstance(s, list) else [s]), data.get("names") or {}


def analyze(samples, names=None, min_events=4, max_cv=0.25):
    """A connection 'event' is a (pid, peer, local port) tuple appearing at a sample time; a new local port means a
    new connection. Beaconing = many new connections to one external peer with near-constant gaps."""
    names = names or {}
    first = {}
    for s in sorted(samples, key=lambda x: x["t"]):
        if is_external(s.get("raddr")):
            first.setdefault((s["pid"], s["raddr"], s["rport"], s["lport"]), s["t"])
    starts = defaultdict(list)
    for (pid, raddr, rport, _), t in first.items():
        starts[(pid, raddr, rport)].append(t)
    out = []
    t0 = min((s["t"] for s in samples), default=0)
    for (pid, raddr, rport), ts in starts.items():
        ts.sort()
        name = names.get(str(pid), f"pid {pid}")
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        if len(ts) >= min_events and statistics.mean(gaps) > 0:
            cv = statistics.pstdev(gaps) / statistics.mean(gaps)
            if cv <= max_cv:
                out.append(Finding("R26-beacon", f"{name} reconnects to {raddr}:{rport} every ~{statistics.mean(gaps) / 1000:.0f}s",
                                   65, "T1071", name, pid, f"{len(ts)} new connections, timing variation {cv:.2f}",
                                   "Steady check-ins to one outside address are typical of remote-access trojans; browsers and updaters can do it too."))
        if ts[0] > t0:
            out.append(Finding("R27-new-peer", f"{name} opened a new outside connection during the watch", 15, "T1071", name, pid, f"{raddr}:{rport}"))
    return sorted(out, key=lambda f: -f.score)
