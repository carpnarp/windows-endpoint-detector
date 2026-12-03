"""py -m endpointdefense.cli <command>

  scan                     snapshot processes, connections and startup entries; report findings
  trace <pid> | --alerts   trace a process (or every alert) back to its parents, download origin and persistence
  downloads [--path P] [--days N] [--quarantine --min-score 70]   score risky files (quarantine only with the flag)
  datascan [--path P ...]  find card numbers / keys / passwords sitting in files (masked output)
  watch [--seconds 60]     watch outbound connections for beaconing
  audit                    read-only security settings check
  harden                   write a commented-out hardening script for YOU to review and run
  eval | redteam           measure the rules on labeled fixtures / evasive variants
Everything is read-only except `downloads --quarantine`, which moves files (reversible).
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import ALERT, REVIEW, beacon, collectors, datascan, downloads, evaluate, evasion, hardening, trace
from .core import trunc
from .rules import analyze_snapshot, triage

RESULTS = Path(__file__).resolve().parent.parent / "results"


def _save(name, obj):
    RESULTS.mkdir(exist_ok=True)
    p = RESULTS / name
    p.write_text(json.dumps(obj, indent=1, default=str), encoding="utf-8")
    return p


def cmd_scan(a):
    t = time.time()
    snap = collectors.snapshot()
    fs = analyze_snapshot(snap, snap["self_pids"])
    rows = triage(fs)
    ext = sum(1 for c in snap["connections"] if c.get("state") == "Established")
    print(f"## Endpoint scan  ({len(snap['processes'])} processes, {ext} established connections, "
          f"{len(snap['autoruns'])} startup entries, {time.time() - t:.0f}s)\n")
    alerts = [r for r in rows if r["score"] >= ALERT]
    review = [r for r in rows if REVIEW <= r["score"] < ALERT]
    print(f"alerts: {len(alerts)}   worth a look: {len(review)}   low: {len(rows) - len(alerts) - len(review)}\n")
    print("| score | process | pid | findings |\n|---|---|---|---|")
    for r in rows:
        if r["score"] >= (REVIEW if not a.all else 0):
            print(f"| {r['score']} | {r['name']} | {r['pid']} | " +
                  "; ".join(f"{f.rule} [{f.attack}] {trunc(f.title, 60)}: {trunc(f.evidence, 70)}" for f in r["findings"][:3]).replace("|", "/") + " |")
    out = _save("scan.json", {"when": time.strftime("%Y-%m-%d %H:%M"), "findings": [f.to_dict() for f in fs]})
    if a.snapshot:
        _save("snapshot.json", snap)
    print(f"\nsaved {out}")
    return snap, fs


def cmd_trace(a):
    snap = collectors.snapshot()
    fs = analyze_snapshot(snap, snap["self_pids"])
    pids = [r["pid"] for r in triage(fs) if r["score"] >= ALERT and r["pid"]] if a.alerts else [a.pid]
    if not pids:
        print("No alerts to trace.")
    for pid in pids:
        t = trace.trace(snap, pid, fs)
        print(trace.render(t) if t else f"pid {pid} is not running")
        print()


def cmd_downloads(a):
    folder = a.path or os.path.join(os.path.expanduser("~"), "Downloads")
    res = downloads.scan(folder, a.days)
    rows = downloads.group(res, folder)
    print(f"## Download guard: {folder}  ({len(res)} risky file(s) in {len(rows)} item(s))\n")
    print("| score | item | modified | why |\n|---|---|---|---|")
    for r in rows:
        print(f"| {r['score']} | {r['name']} | {r['modified']} | {trunc('; '.join(r['reasons']), 180)} |")
    _save("downloads.json", res)
    if a.quarantine:
        q = downloads.quarantine(res, os.path.join(os.path.expanduser("~"), "EndpointQuarantine"), a.min_score)
        print(f"\nquarantined {len(q)} file(s) into ~/EndpointQuarantine (restore with downloads.restore)")


def cmd_datascan(a):
    roots = a.path or [os.path.join(os.path.expanduser("~"), d) for d in ("Downloads", "Desktop", "Documents")]
    res, n = datascan.scan([r for r in roots if os.path.isdir(r)])
    likely = [r for r in res if r["likely"]]
    print(f"## Sensitive data exposure  ({n} files read; {len(likely)} likely, {len(res) - len(likely)} possible; values are masked)\n")
    if likely:
        print("| file | found | examples |\n|---|---|---|")
        for r in sorted(likely, key=lambda r: r["path"]):
            print(f"| {r['path']} | {r['counts']} | {', '.join(r['examples'])} |")
    else:
        print("No likely card numbers, private keys, access keys or plaintext passwords found.")
    if len(res) > len(likely):
        print(f"\n{len(res) - len(likely)} file(s) had card-shaped numbers with no card wording nearby "
              f"(usually IDs or measurements); listed in results/datascan.json.")
    _save("datascan.json", {"files_read": n, "results": res})


def cmd_watch(a):
    print(f"watching outbound connections for {a.seconds}s ...", flush=True)
    s, names = beacon.collect(a.seconds, a.interval)
    fs = beacon.analyze(s, names)
    print(f"\n## Connection watch ({len(s)} samples)\n")
    for f in fs:
        if f.score >= 15:
            print(f"- [{f.score}] {f.title} ({f.evidence})")
    if not fs:
        print("no beaconing or new outside peers seen")
    _save("watch.json", [f.to_dict() for f in fs])


def cmd_audit(a):
    res = hardening.checks(hardening.collect())
    print("## Security settings audit (read-only)\n\n| status | check | detail |\n|---|---|---|")
    for r in res:
        print(f"| {r['status']} | {r['check']} | {r['detail']} |")
    _save("audit.json", res)
    return res


def cmd_harden(a):
    res = hardening.checks(hardening.collect())
    p = RESULTS / "harden-recommendations.ps1"
    RESULTS.mkdir(exist_ok=True)
    p.write_text(hardening.script(res), encoding="utf-8")
    print(f"wrote {p} ({sum(1 for r in res if r['fix'])} recommendation(s)). Nothing was changed; review it and run what you choose.")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("--all", action="store_true"); s.add_argument("--snapshot", action="store_true")
    t = sub.add_parser("trace"); t.add_argument("pid", nargs="?", type=int); t.add_argument("--alerts", action="store_true")
    d = sub.add_parser("downloads"); d.add_argument("--path"); d.add_argument("--days", type=int)
    d.add_argument("--quarantine", action="store_true"); d.add_argument("--min-score", type=int, default=70)
    ds = sub.add_parser("datascan"); ds.add_argument("--path", nargs="*")
    w = sub.add_parser("watch"); w.add_argument("--seconds", type=int, default=60); w.add_argument("--interval", type=float, default=2.0)
    sub.add_parser("audit"); sub.add_parser("harden"); sub.add_parser("eval"); sub.add_parser("redteam")
    a = ap.parse_args(argv)
    if a.cmd == "eval":
        rows = evaluate.run(); print(evaluate.report(rows)); _save("eval.json", rows)
    elif a.cmd == "redteam":
        for label, vs in (("initial batch", evasion.build()), ("unseen batch (written after fixes)", evasion.unseen())):
            print(f"### {label}"); print(evasion.report(evasion.run(vs))); print()
    else:
        {"scan": cmd_scan, "trace": cmd_trace, "downloads": cmd_downloads, "datascan": cmd_datascan, "watch": cmd_watch,
         "audit": cmd_audit, "harden": cmd_harden}[a.cmd](a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
