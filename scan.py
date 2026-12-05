#!/usr/bin/env python3
"""Secretscan CLI.

usage: python scan.py PATH [--json out.json] [--html out.html] [--fail-on LEVEL]
Exit code 1 when a finding at or above --fail-on exists (default: none fails).
"""
import argparse
import json
import sys

from secretscan.dashboard import render_dashboard
from secretscan.rules import SEVERITY_ORDER
from secretscan.scanner import scan_path, summarize


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find leaked credentials in a source tree.")
    ap.add_argument("path")
    ap.add_argument("--json")
    ap.add_argument("--html")
    ap.add_argument("--fail-on", choices=list(SEVERITY_ORDER))
    ap.add_argument("--ignore", action="append", default=[], help="directory name to skip (repeatable)")
    a = ap.parse_args(argv)
    findings, scanned, skipped = scan_path(a.path, ignore=a.ignore)
    rep = summarize(findings, scanned, skipped)
    print(f"Scanned {scanned} files ({skipped} skipped): {len(findings)} findings")
    for s, c in rep["by_severity"].items():
        print(f"  {s:9s} {c}")
    for f in findings[:20]:
        print(f"  [{f['severity']}] {f['rule']} {f['path']}:{f['line']} {f['match']}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, indent=2)
    if a.html:
        with open(a.html, "w", encoding="utf-8") as fh:
            fh.write(render_dashboard(rep, a.path))
    if a.fail_on and any(SEVERITY_ORDER[f["severity"]] <= SEVERITY_ORDER[a.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
