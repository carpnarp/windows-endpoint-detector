"""Download guard: score files in Downloads (or any folder) for the tricks that turn a download into remote access:
executable or script types, double extensions, right-to-left-override names, files whose content doesn't match
their extension, archives hiding executables, disk images (they strip Mark-of-the-Web), and remote-access
installers. Read-only unless quarantine() is called explicitly, which MOVES files (reversible, see restore()).
"""
import json
import os
import re
import shutil
import time
import zipfile

from .rules import REMOTE_TOOLS
from .trace import motw, sha256

RISKY_EXT = {".exe": 50, ".scr": 70, ".com": 60, ".pif": 70, ".msi": 40, ".msix": 35, ".appx": 35, ".bat": 50, ".cmd": 50,
             ".ps1": 50, ".vbs": 65, ".vbe": 70, ".js": 55, ".jse": 70, ".wsf": 65, ".wsh": 65, ".hta": 75, ".lnk": 55,
             ".iso": 50, ".img": 50, ".vhd": 50, ".vhdx": 50, ".dll": 45, ".cpl": 65, ".jar": 45, ".reg": 40, ".msc": 40,
             ".chm": 45, ".xll": 65, ".docm": 40, ".xlsm": 40, ".pptm": 40, ".url": 35, ".one": 40}
DOC_EXT = r"(?:pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp4|mp3|csv|zip)"
DOUBLE = re.compile(rf"(?i)\.{DOC_EXT}[\s_.]*\.(?:exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|hta|lnk|msi|wsf|cpl)$")
PADDED = re.compile(r"(?i)\s{4,}\.(?:exe|scr|com|bat|cmd|js|vbs|hta|lnk)$")
BIDI = re.compile("[‪-‮⁦-⁩​-‏]")
# Game hacks, injectors and exploit "executors" were added after the first real run: they are a leading infostealer
# delivery route and the guard scored QTRHacker.exe like any ordinary program.
LURE = re.compile(r"(?i)(invoice|payment|receipt|urgent|statement|crack|keygen|key[-_ ]?gen|activator|free[-_ ]?robux|robux|cheat|"
                  r"hack|injector|executor|exploit|spoofer|unlocker|loader|setup_?\d|update)")
MAGIC = [(b"MZ", "Windows executable"), (b"PK\x03\x04", "zip"), (b"%PDF", "pdf"), (b"Rar!", "rar"), (b"7z\xbc\xaf", "7z")]
# Extensions that ARE Windows executables by design. .pyd (Python extension modules) was missing and produced 49
# false "disguised executable" alerts on the first real run.
EXEC_MAGIC_OK = {".exe", ".dll", ".scr", ".com", ".cpl", ".sys", ".msi", ".pif", ".xll", ".ocx", ".efi", ".mui",
                 ".pyd", ".node", ".winmd", ".drv", ".ax", ".acm", ".tsp", ".vst3", ".aex", ".asi"}


def _magic(path):
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return None
    return next((label for sig, label in MAGIC if head.startswith(sig)), None)


def score_file(path):
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    score, reasons, attack = 0, [], set()
    if ext in RISKY_EXT:
        score = RISKY_EXT[ext]
        reasons.append(f"{ext} files can run code")
        attack.add("T1204.002")
    if DOUBLE.search(name) or PADDED.search(name):
        score += 35
        reasons.append("double or padded extension hides the real type")
        attack.add("T1036.007")
    if BIDI.search(name):
        score += 40
        reasons.append("invisible direction-control characters in the name")
        attack.add("T1036.002")
    kind = _magic(path)
    if kind == "Windows executable" and ext not in EXEC_MAGIC_OK:
        score += 70
        reasons.append(f"content is a Windows executable but the name says {ext or 'no extension'}")
        attack.add("T1036.008")
    if ext in (".iso", ".img", ".vhd", ".vhdx"):
        score += 10
        reasons.append("disk images drop the downloaded-from-internet mark from files inside")
        attack.add("T1553.005")
    if ext == ".zip" or kind == "zip":
        try:
            with zipfile.ZipFile(path) as z:
                inner = [i for i in z.infolist() if os.path.splitext(i.filename)[1].lower() in RISKY_EXT]
                if inner:
                    score += 45
                    reasons.append(f"archive contains {len(inner)} runnable file(s), e.g. {inner[0].filename}")
                    attack.add("T1204.002")
                if any(i.flag_bits & 0x1 for i in z.infolist()):
                    score += 25
                    reasons.append("password-protected archive (blocks antivirus scanning)")
                    attack.add("T1027")
        except (zipfile.BadZipFile, OSError):
            pass
    stem = re.sub(r"[^a-z0-9]", "", os.path.splitext(name)[0].lower())
    rat = next((label for key, label in REMOTE_TOOLS.items() if key in stem), None)
    if rat and ext in (".exe", ".msi", ".zip"):
        score += 30
        reasons.append(f"remote-access software installer ({rat}): only keep it if you meant to")
        attack.add("T1219")
    if score and LURE.search(name):
        score += 10
        reasons.append("lure-style name")
    if not score:
        return None
    mark = motw(path)
    if mark and mark["zone"] >= 3:
        reasons.append(f"downloaded from {mark['host_url'] or 'the internet'}")
    elif ext in RISKY_EXT:
        reasons.append("no downloaded-from-internet mark (stripped, extracted, or copied in)")
    st = os.stat(path)
    return {"path": path, "name": name, "score": min(score, 100), "reasons": reasons, "attack": sorted(attack),
            "size": st.st_size, "modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
            "origin": mark, "sha256": sha256(path)}


def scan(folder, days=None, depth=2):
    out, cutoff = [], (time.time() - days * 86400) if days else None
    base = folder.rstrip("\\/").count(os.sep)
    for dirpath, dirs, files in os.walk(folder):
        if dirpath.count(os.sep) - base >= depth:
            dirs[:] = []
        for fn in files:
            p = os.path.join(dirpath, fn)
            try:
                if cutoff and os.path.getmtime(p) < cutoff:
                    continue
                r = score_file(p)
            except OSError:
                continue
            if r:
                out.append(r)
    return sorted(out, key=lambda r: -r["score"])


def group(findings, folder):
    """Top-level files stay individual; everything inside a subfolder (an unpacked program) becomes one row per
    subfolder, scored by its riskiest file. The first real run listed 141 rows, mostly DLLs of unpacked apps."""
    rows, sub = [], {}
    root = os.path.abspath(folder)
    for f in findings:
        rel = os.path.relpath(f["path"], root)
        parts = rel.split(os.sep)
        if len(parts) == 1:
            rows.append({**f, "kind": "file"})
            continue
        g = sub.setdefault(parts[0], {"name": parts[0] + os.sep, "path": os.path.join(root, parts[0]), "score": 0, "files": 0,
                                      "reasons": [], "modified": f["modified"], "kind": "folder", "top": None})
        g["files"] += 1
        if f["score"] > g["score"]:
            g["score"], g["top"] = f["score"], f["name"]
            g["reasons"] = [f"{f['name']}: " + "; ".join(f["reasons"])]
    for g in sub.values():
        g["reasons"] = [f"{g['files']} runnable file(s) in an unpacked folder; riskiest: " + g["reasons"][0]]
        rows.append(g)
    return sorted(rows, key=lambda r: -r["score"])


def quarantine(findings, qdir, min_score=70):
    """Move high-scoring files into qdir with a non-runnable extension and a manifest. Reversible with restore()."""
    os.makedirs(qdir, exist_ok=True)
    mpath = os.path.join(qdir, "manifest.json")
    manifest = json.load(open(mpath, encoding="utf-8")) if os.path.exists(mpath) else []
    moved = []
    for f in findings:
        if f["score"] < min_score or not os.path.exists(f["path"]):
            continue
        dest = os.path.join(qdir, f"{(f['sha256'] or str(time.time_ns()))[:16]}_{f['name']}.quarantined")
        shutil.move(f["path"], dest)
        manifest.append({"original": f["path"], "quarantined": dest, "score": f["score"], "reasons": f["reasons"], "when": time.time()})
        moved.append(dest)
    json.dump(manifest, open(mpath, "w", encoding="utf-8"), indent=1)
    return moved


def restore(qdir, original_path):
    mpath = os.path.join(qdir, "manifest.json")
    manifest = json.load(open(mpath, encoding="utf-8"))
    for m in manifest:
        if m["original"] == original_path and os.path.exists(m["quarantined"]):
            shutil.move(m["quarantined"], m["original"])
            manifest.remove(m)
            json.dump(manifest, open(mpath, "w", encoding="utf-8"), indent=1)
            return True
    return False
