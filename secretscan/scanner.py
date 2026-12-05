"""Walk a directory and report secrets, with values redacted."""
import math
import os
from collections import Counter

from .rules import PLACEHOLDER, RULES, SEVERITY_ORDER

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".idea"}
MAX_BYTES = 1_000_000


def redact(value):
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def is_binary(chunk):
    return b"\x00" in chunk


def scan_text(text, path="<text>"):
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if "secretscan:ignore" in line or len(line) > 2000:
            continue
        seen = set()
        for rule_id, severity, rx in RULES:
            for m in rx.finditer(line):
                value = m.group(1) if m.groups() and m.lastindex else m.group(0)
                if value in seen:
                    continue
                if rule_id in ("hardcoded-password", "db-url-password"):
                    if PLACEHOLDER.match(value) or entropy(value) < 2.5:
                        continue
                seen.add(value)
                findings.append({
                    "path": path, "line": lineno, "rule": rule_id,
                    "severity": severity, "match": redact(value),
                })
    return findings


def scan_path(root, ignore=()):
    """Return (findings, files_scanned, files_skipped)."""
    findings, scanned, skipped = [], 0, 0
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d not in ignore)
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                if os.path.getsize(full) > MAX_BYTES:
                    skipped += 1
                    continue
                with open(full, "rb") as fh:
                    data = fh.read()
            except OSError:
                skipped += 1
                continue
            if is_binary(data[:4096]):
                skipped += 1
                continue
            scanned += 1
            findings.extend(scan_text(data.decode("utf-8", "replace"), rel))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["path"], f["line"]))
    return findings, scanned, skipped


def summarize(findings, scanned, skipped):
    by_sev = Counter(f["severity"] for f in findings)
    by_rule = Counter(f["rule"] for f in findings)
    by_file = Counter(f["path"] for f in findings)
    return {
        "files_scanned": scanned, "files_skipped": skipped, "total_findings": len(findings),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITY_ORDER},
        "by_rule": dict(by_rule.most_common()),
        "top_files": by_file.most_common(8),
        "findings": findings,
    }
