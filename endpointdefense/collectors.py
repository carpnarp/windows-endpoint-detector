"""Live Windows collection (read-only). One PowerShell session gathers processes (with signature status and the
PE file's original name), TCP connections and persistence entries, and returns a snapshot dict.
Nothing is modified. The script is fed through stdin so the collector's own command line stays harmless.
"""
import json
import os

from .core import run_ps

SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$procs = Get-CimInstance Win32_Process | ForEach-Object {
  [pscustomobject]@{ pid=[int]$_.ProcessId; ppid=[int]$_.ParentProcessId; name=$_.Name; path=$_.ExecutablePath;
    cmdline=$_.CommandLine; created=$(if ($_.CreationDate) { $_.CreationDate.ToString('o') } else { $null }) }
}
$cache = @{}
$procOut = foreach ($p in $procs) {
  $sig=$null; $pub=$null; $orig=$null
  if ($p.path) {
    if (-not $cache.ContainsKey($p.path)) {
      $s2=$null; $pb=$null; $low=$p.path.ToLower()
      # OS folders are catalog-signed; every other folder (including C:\Windows\Temp) gets a real signature check
      if (-not ($low.StartsWith('c:\windows\system32\') -or $low.StartsWith('c:\windows\syswow64\') -or $low.StartsWith('c:\windows\winsxs\') -or $low -eq 'c:\windows\explorer.exe')) {
        $a = Get-AuthenticodeSignature -LiteralPath $p.path
        $s2 = [string]$a.Status
        if ($a.SignerCertificate) { $pb = $a.SignerCertificate.Subject }
      }
      $o2 = $null
      try { $o2 = (Get-Item -LiteralPath $p.path).VersionInfo.OriginalFilename } catch {}
      $cache[$p.path] = @($s2, $pb, $o2)
    }
    $c = $cache[$p.path]; $sig=$c[0]; $pub=$c[1]; $orig=$c[2]
  }
  [pscustomobject]@{ pid=$p.pid; ppid=$p.ppid; name=$p.name; path=$p.path; cmdline=$p.cmdline; created=$p.created; sig=$sig; publisher=$pub; orig=$orig }
}
$conns = Get-NetTCPConnection | ForEach-Object {
  [pscustomobject]@{ pid=[int]$_.OwningProcess; state=[string]$_.State; laddr=$_.LocalAddress; lport=[int]$_.LocalPort; raddr=$_.RemoteAddress; rport=[int]$_.RemotePort }
}
$auto = @()
foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce') {
  $props = Get-ItemProperty -LiteralPath $k
  if ($props) { foreach ($n in $props.PSObject.Properties) { if ($n.Name -notlike 'PS*') { $auto += [pscustomobject]@{ kind='RunKey'; name=$n.Name; command=[string]$n.Value } } } }
}
foreach ($d in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")) {
  Get-ChildItem -LiteralPath $d -File | ForEach-Object { $auto += [pscustomobject]@{ kind='StartupFolder'; name=$_.Name; command=$_.FullName } }
}
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
  foreach ($a in $_.Actions) { if ($a.Execute) { $auto += [pscustomobject]@{ kind='ScheduledTask'; name=$_.TaskName; command=(("$($a.Execute) $($a.Arguments)").Trim()) } } }
}
Get-CimInstance Win32_Service | Where-Object { $_.PathName -and ($_.PathName -notmatch '^"?[cC]:\\Windows\\') } | ForEach-Object {
  $auto += [pscustomobject]@{ kind='Service'; name=$_.Name; command=[string]$_.PathName }
}
@{ collector_pid=$PID; processes=@($procOut); connections=@($conns); autoruns=@($auto) } | ConvertTo-Json -Depth 4 -Compress
"""


def _list(x):
    return x if isinstance(x, list) else [] if x is None else [x]


def snapshot(timeout=240):
    data = json.loads(run_ps(SCRIPT, timeout))
    snap = {k: _list(data.get(k)) for k in ("processes", "connections", "autoruns")}
    snap["collector_pid"] = data.get("collector_pid")
    snap["self_pids"] = [os.getpid(), data.get("collector_pid")]
    for p in snap["processes"]:
        p["cmdline"] = p.get("cmdline") or ""
    for c in snap["connections"]:
        c["raddr"] = c.get("raddr") or ""
    return snap
