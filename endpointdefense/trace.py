"""Trace a process back to where it came from: parent chain, children, network peers, persistence entries that
start it, and the download origin of its executable (the Mark-of-the-Web Zone.Identifier stream Windows attaches
to files fetched from the internet). Read-only.
"""
import hashlib
import os

from .core import is_external, trunc
from .rules import analyze_snapshot


def motw(path):
    """Read the Zone.Identifier alternate data stream: ZoneId 3 = internet, plus HostUrl / ReferrerUrl."""
    try:
        with open(path + ":Zone.Identifier", encoding="utf-8", errors="replace") as f:
            kv = dict(line.strip().split("=", 1) for line in f if "=" in line)
        return {"zone": int(kv.get("ZoneId", 0)), "host_url": kv.get("HostUrl"), "referrer": kv.get("ReferrerUrl")}
    except (OSError, ValueError):
        return None


def sha256(path, limit=200 * 1024 * 1024):
    try:
        if os.path.getsize(path) > limit:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def trace(snap, pid, findings=None):
    by_pid = {p["pid"]: p for p in snap["processes"]}
    if pid not in by_pid:
        return None
    findings = findings if findings is not None else analyze_snapshot(snap, snap.get("self_pids", ()))
    fmap = {}
    for f in findings:
        fmap.setdefault(f.pid, []).append(f)
    chain, cur, seen = [], by_pid[pid], set()
    while cur and cur["pid"] not in seen:  # PIDs get reused, so stop at loops and at parents that started later
        seen.add(cur["pid"])
        chain.append(cur)
        par = by_pid.get(cur.get("ppid"))
        if par and par.get("created") and cur.get("created") and par["created"] > cur["created"]:
            break
        cur = par
    target = by_pid[pid]
    path = target.get("path") or ""
    exe_name = os.path.basename(path).lower() if path else target["name"].lower()
    return {
        "target": target,
        "lineage": [{"pid": p["pid"], "name": p["name"], "path": p.get("path"), "sig": p.get("sig"),
                     "cmdline": trunc(p.get("cmdline"), 200), "findings": [f.to_dict() for f in fmap.get(p["pid"], [])]} for p in chain],
        "children": [{"pid": p["pid"], "name": p["name"], "cmdline": trunc(p.get("cmdline"), 160)}
                     for p in snap["processes"] if p.get("ppid") == pid and p["pid"] != pid],
        "connections": [c for c in snap.get("connections", []) if c["pid"] == pid],
        "external_peers": sorted({f"{c['raddr']}:{c['rport']}" for c in snap.get("connections", []) if c["pid"] == pid and is_external(c["raddr"])}),
        "persistence": [a for a in snap.get("autoruns", []) if exe_name and exe_name in a.get("command", "").lower()],
        "origin": motw(path) if path and os.path.exists(path) else None,
        "sha256": sha256(path) if path and os.path.exists(path) else None,
    }


def render(t):
    tg = t["target"]
    L = [f"## Trace: {tg['name']} (pid {tg['pid']})", "", "**Lineage** (target first, then its parents):"]
    for i, p in enumerate(t["lineage"]):
        flag = " - " + "; ".join(f"{f['rule']} ({f['score']})" for f in p["findings"]) if p["findings"] else ""
        L.append(f"{'  ' * i}- `{p['name']}` pid {p['pid']} sig={p['sig']} `{p['path']}`{flag}")
        L.append(f"{'  ' * i}  cmd: `{p['cmdline']}`")
    o = t["origin"]
    L += ["", "**Origin of the executable:** " + (
        f"downloaded from the internet (zone {o['zone']}), host `{o['host_url']}`, referrer `{o['referrer']}`" if o and o["zone"] >= 3
        else f"zone {o['zone']}" if o else "no Mark-of-the-Web (installed locally, extracted from an archive, or the mark was stripped)")]
    L.append(f"**SHA-256:** `{t['sha256']}` (look it up yourself on a reputation service; nothing is uploaded)")
    L.append("**External peers:** " + (", ".join(t["external_peers"]) or "none"))
    L.append("**Starts at boot via:** " + ("; ".join(f"{a['kind']} {a['name']}" for a in t["persistence"]) or "nothing found"))
    L.append("**Children:** " + (", ".join(f"{c['name']} ({c['pid']})" for c in t["children"]) or "none"))
    return "\n".join(L)
