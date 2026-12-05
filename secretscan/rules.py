"""Detection rules. Each rule has an id, severity and a compiled regex."""
import re

RULES = [
    ("aws-access-key", "high", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", "high", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    ("slack-token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,48}\b")),
    ("google-api-key", "high", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe-live-key", "high", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{24,}\b")),
    ("private-key", "critical", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("jwt", "medium", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("db-url-password", "high", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s@/]{4,})@[^\s/]+")),
    ("hardcoded-password", "medium",
     re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token)\b\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]")),
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|changeme|change_me|your[_-].*|example.*|<.*>|\$\{.*\}|\{\{.*\}\}|dummy.*|test.*|password|secret|todo.*|none|null)$")
