#!/usr/bin/env python3
"""Build a throwaway sample_repo/ containing FAKE credentials.

Fake secrets are assembled at runtime so no real-looking token is ever
committed to this repository.
"""
import os
import random

R = random.Random(7)
A = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def rnd(n, alphabet=A):
    return "".join(R.choice(alphabet) for _ in range(n))


FILES = {
    "app/config.py": [
        "import os",
        "AWS_KEY = '" + "AK" + "IA" + rnd(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") + "'",
        "DB = 'postgres://admin:" + rnd(14) + "@db.internal:5432/app'",
        "password = '" + rnd(16) + "'",
        "api_key = 'changeme'  # placeholder, ignored",
        "SAFE = os.environ['TOKEN']",
    ],
    "app/github.py": ["TOKEN = '" + "gh" + "p_" + rnd(36) + "'"],
    "deploy/notify.sh": [
        "curl -H 'X: " + "xo" + "xb-" + rnd(12, "0123456789") + "-" + rnd(24) + "' https://example.test",
        "STRIPE=" + "sk" + "_live_" + rnd(28),
        "KEY=" + "AI" + "za" + rnd(35),
    ],
    "keys/id_rsa": ["-----BEGIN " + "RSA PRIVATE KEY-----", rnd(40), "-----END " + "RSA PRIVATE KEY-----"],
    "web/session.js": ["const jwt = '" + "ey" + "J" + rnd(12) + ".eyJ" + rnd(20) + "." + rnd(24) + "';"],
    "README.md": ["# Sample", "Nothing secret here.", "token = 'abcd1234efgh' # secretscan:ignore"],
}


def build(root="sample_repo"):
    for rel, lines in FILES.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    with open(os.path.join(root, "logo.bin"), "wb") as fh:
        fh.write(b"\x00\x01\x02binary")
    return root


if __name__ == "__main__":
    print("Wrote", build())
