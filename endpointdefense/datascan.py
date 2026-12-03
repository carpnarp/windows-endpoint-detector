"""Find sensitive data sitting in your files: what an infostealer would grab first. Card numbers (Luhn-checked,
known card prefixes), private keys, cloud access keys and plaintext passwords.

Privacy: matches are MASKED before they leave this module (cards show only the last 4 digits; secrets show only a
type). Nothing is uploaded. Results describe where the exposure is, not the data itself.
"""
import os
import re
import zipfile

TEXT_EXT = {".txt", ".csv", ".log", ".json", ".xml", ".md", ".ini", ".cfg", ".conf", ".env", ".yml", ".yaml", ".html",
            ".htm", ".sql", ".ps1", ".py", ".js", ".bat", ".cmd", ".tsv", ".rtf"}
OFFICE_EXT = {".docx", ".xlsx", ".pptx"}
# Real-run fix: digit runs inside decimals (0.41111111111111111) and hex hashes passed the checksum and showed up as
# "cards" in game JSON. A card number must now stand alone: no letter, digit or '.' glued to either end.
CARD = re.compile(r"(?<![\w.\-])(?:\d[ -]?){12,18}\d(?![\w\-]|\.\d)")
CARD_CONTEXT = re.compile(r"(?i)\b(?:card|visa|mastercard|amex|discover|cvv|cvc|exp(?:iry|iration)?|billing)\b")
CODE_EXT = {".py", ".js", ".ps1", ".bat", ".cmd", ".html", ".htm"}
PLACEHOLDER = re.compile(r"(?i)^(?:password|passwd|changeme|example|xxx+|\*+|none|null|true|false|test\w*|secret|your\w*)$")
SECRETS = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
]
# Real-run fix: in code, "password = None" and "password = self.pw" are variables, not secrets; require a quoted
# literal there. Config/text files keep the plain form.
# (?<![a-z]) not \b: "db_password=" has no word boundary before "password" (test caught this).
PW_CODE = re.compile(r"(?i)(?<![a-z])(?:password|passwd|pwd)\s*[:=]\s*(['\"])([^'\"\s]{6,})\1")
PW_TEXT = re.compile(r"(?i)(?<![a-z])(?:password|passwd|pwd)\s*[:=]\s*['\"]?([^\s'\"<>$%{(\[]{6,})")


def luhn(d):
    s, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n *= 2
            n -= 9 if n > 9 else 0
        s += n
        alt = not alt
    return s % 10 == 0


def card_brand(d):
    n, two, four = len(d), int(d[:2]), int(d[:4])
    if d[0] == "4" and n in (13, 16, 19):
        return "Visa"
    if (51 <= two <= 55 or 2221 <= four <= 2720) and n == 16:
        return "Mastercard"
    if two in (34, 37) and n == 15:
        return "Amex"
    if (d.startswith("6011") or d.startswith("65") or 644 <= int(d[:3]) <= 649) and n in (16, 19):
        return "Discover"
    if 3528 <= four <= 3589 and n in (16, 19):
        return "JCB"
    return None


def scan_text(text, ext=".txt"):
    hits = []
    for m in CARD.finditer(text):
        d = re.sub(r"\D", "", m.group(0))
        brand = card_brand(d) if 13 <= len(d) <= 19 else None
        if brand and luhn(d):
            ctx = text[max(0, m.start() - 60): m.end() + 60]
            hits.append({"type": "card", "brand": brand, "masked": f"{brand} ending {d[-4:]}",
                         "confidence": "likely" if CARD_CONTEXT.search(ctx) else "possible"})
    for name, rx in SECRETS:
        for _ in rx.finditer(text):
            hits.append({"type": name, "masked": name.replace("_", " "), "confidence": "likely"})
    for m in (PW_CODE if ext in CODE_EXT else PW_TEXT).finditer(text):
        if not PLACEHOLDER.match(m.group(m.lastindex)):
            hits.append({"type": "plaintext_password", "masked": "plaintext password", "confidence": "likely"})
    return hits


def _read(path):
    ext = os.path.splitext(path)[1].lower()
    if ext in OFFICE_EXT:
        try:
            with zipfile.ZipFile(path) as z:
                parts = [n for n in z.namelist() if n.endswith(".xml") and ("document" in n or "sharedStrings" in n or "slide" in n or "sheet" in n)]
                return re.sub(r"<[^>]+>", " ", " ".join(z.read(n).decode("utf-8", "ignore") for n in parts[:50]))
        except (zipfile.BadZipFile, OSError, KeyError):
            return ""
    with open(path, "rb") as f:
        raw = f.read()
    if b"\x00" in raw[:4096] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return ""  # binary
    for enc in ("utf-8", "utf-16"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", "ignore")


def scan(roots, max_bytes=5 * 1024 * 1024, max_files=20000):
    results, scanned = [], 0
    for root in roots:
        for dirpath, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d.lower() not in ("node_modules", "__pycache__", "venv", ".git")]
            for fn in files:
                ext = os.path.splitext(fn)[1].lower()
                if ext not in TEXT_EXT and ext not in OFFICE_EXT:
                    continue
                p = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(p) > max_bytes:
                        continue
                    hits = scan_text(_read(p), ext)
                except OSError:
                    continue
                scanned += 1
                if hits:
                    kinds = {}
                    for h in hits:
                        kinds[h["type"]] = kinds.get(h["type"], 0) + 1
                    results.append({"path": p, "counts": kinds, "examples": sorted({h["masked"] for h in hits})[:3],
                                    "likely": any(h["confidence"] == "likely" for h in hits)})
                if scanned >= max_files:
                    return results, scanned
    return results, scanned
