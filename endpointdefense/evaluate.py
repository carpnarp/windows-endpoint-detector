"""Score the rules on labeled fixtures: precision, recall, false positives and misses at several thresholds."""
from collections import defaultdict

from . import ALERT, fixtures
from .rules import analyze_snapshot


def run(cases=None):
    rows = []
    for c in cases or fixtures.fresh():
        fs = analyze_snapshot(c["snapshot"])
        top = fs[0] if fs else None
        rows.append({"id": c["id"], "label": c["label"], "technique": c["technique"], "note": c["note"],
                     "known_miss": c["known_miss"], "score": top.score if top else 0,
                     "top": f"{top.rule} ({top.score})" if top else "-", "n_findings": len(fs)})
    return rows


def metrics(rows, threshold=ALERT):
    tp = sum(r["label"] == "malicious" and r["score"] >= threshold for r in rows)
    fn = sum(r["label"] == "malicious" and r["score"] < threshold for r in rows)
    fp = sum(r["label"] == "benign" and r["score"] >= threshold for r in rows)
    tn = sum(r["label"] == "benign" and r["score"] < threshold for r in rows)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {"threshold": threshold, "tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": prec, "recall": rec,
            "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
            "false_positives": [f"{r['id']} {r['note']} -> {r['top']}" for r in rows if r["label"] == "benign" and r["score"] >= threshold],
            "misses": [f"{r['id']} {r['note'] or r['technique']} -> {r['top']}" for r in rows if r["label"] == "malicious" and r["score"] < threshold]}


def by_tactic(rows, threshold=ALERT):
    g = defaultdict(lambda: [0, 0])
    for r in rows:
        if r["label"] == "malicious":
            k = r["technique"].split(".")[0]
            g[k][1] += 1
            g[k][0] += r["score"] >= threshold
    return dict(sorted(g.items()))


def report(rows):
    L = [f"cases: {len(rows)} ({sum(r['label'] == 'malicious' for r in rows)} malicious, {sum(r['label'] == 'benign' for r in rows)} benign)", "",
         "| threshold | precision | recall | F1 | TP | FP | FN |", "|---|---|---|---|---|---|---|"]
    for t in (40, 60, 80):
        m = metrics(rows, t)
        L.append(f"| {t} | {m['precision']:.2f} | {m['recall']:.2f} | {m['f1']:.2f} | {m['tp']} | {m['fp']} | {m['fn']} |")
    m = metrics(rows)
    L += ["", f"At the alert threshold ({ALERT}):", "- false positives: " + ("; ".join(m["false_positives"]) or "none"),
          "- misses: " + ("; ".join(m["misses"]) or "none")]
    return "\n".join(L)
