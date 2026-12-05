# Codifyre AI - Secretscan

A small, dependency-free scanner that finds leaked credentials in a source tree before they reach Git history.

Part of the **Codifyre AI** series of small, complete tools by Yogesh Ramasubbu.

## What it detects

AWS access keys, GitHub tokens, Slack tokens, Google API keys, Stripe live keys, private key blocks, JWTs, passwords inside database URLs, and hardcoded `password`/`secret`/`token` assignments. Placeholders (`changeme`, `your-key-here`, `${VAR}`) and low-entropy values are ignored to keep noise down.

Matched values are **redacted** in every output (`AKIA************2EPF`). Nothing secret is stored.

## Quickstart

```bash
python gen_sample.py                       # builds sample_repo/ with FAKE credentials
python scan.py sample_repo --json out/report.json --html out/dashboard.html
python scan.py . --fail-on high            # use in CI: exit code 1 on high or critical
python -m unittest discover -s tests       # the unit tests
```

Python 3.8+, standard library only.

## Options

| Flag | Meaning |
|------|---------|
| `--json FILE` | write the full report as JSON |
| `--html FILE` | write a self-contained dark/light dashboard |
| `--fail-on LEVEL` | exit 1 if a finding at or above `critical`, `high`, `medium` or `low` exists |
| `--ignore NAME` | skip a directory name (repeatable) |

Add `secretscan:ignore` in a comment to silence a single line. `.git`, `node_modules`, virtualenvs, binary files and files over 1 MB are skipped.

## Sample output

```
Scanned 6 files (1 skipped): 9 findings
  critical  1
  high      6
  medium    2
  [critical] private-key keys/id_rsa:1
  [high] aws-access-key app/config.py:2 AKIA************2EPF
  [high] github-token app/github.py:1 ghp_********************************SXpf
```

## Layout

```
scan.py                CLI
gen_sample.py          builds a fake-secret sample repo at runtime
secretscan/rules.py    detection rules and placeholder filter
secretscan/scanner.py  walker, entropy check, redaction, summary
secretscan/dashboard.py HTML dashboard
tests/                 unit tests
out/                   sample report and dashboard
```

The sample secrets are assembled at runtime, so no real-looking token is committed here.

## License

MIT. Copyright (c) 2026 Yogesh Ramasubbu.
