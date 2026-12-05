import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import gen_sample
import scan
from secretscan.dashboard import render_dashboard
from secretscan.scanner import entropy, redact, scan_path, scan_text, summarize


def rules(text):
    return [f["rule"] for f in scan_text(text)]


class RuleTests(unittest.TestCase):
    def test_aws(self):
        self.assertEqual(rules("k = " + "AK" + "IA" + "ABCDEFGHIJKLMNOP"), ["aws-access-key"])

    def test_github(self):
        self.assertIn("github-token", rules("t=" + "gh" + "p_" + "a" * 36))

    def test_private_key_critical(self):
        f = scan_text("-----BEGIN " + "OPENSSH PRIVATE KEY-----")
        self.assertEqual(f[0]["severity"], "critical")

    def test_placeholder_ignored(self):
        self.assertEqual(rules("password = 'changeme'"), [])
        self.assertEqual(rules("api_key = 'your-api-key-here'"), [])

    def test_low_entropy_ignored(self):
        self.assertEqual(rules("password = 'aaaaaaaaaa'"), [])

    def test_real_looking_password(self):
        self.assertEqual(rules("password = 'k9Xv2LmQ8pZr'"), ["hardcoded-password"])

    def test_db_url(self):
        self.assertEqual(rules("u='postgres://bob:k9Xv2LmQ8p@h/db'"), ["db-url-password"])

    def test_ignore_marker(self):
        self.assertEqual(rules("password = 'k9Xv2LmQ8pZr' # secretscan:ignore"), [])

    def test_clean_line(self):
        self.assertEqual(rules("x = os.environ['PASSWORD']"), [])


class HelperTests(unittest.TestCase):
    def test_redact(self):
        self.assertEqual(redact("abcd1234efgh5678"), "abcd********5678")
        self.assertEqual(redact("short"), "*****")

    def test_entropy(self):
        self.assertEqual(entropy("aaaa"), 0.0)
        self.assertGreater(entropy("abcdef"), 2.5)

    def test_redaction_never_leaks(self):
        secret = "k9Xv2LmQ8pZrTT"
        f = scan_text("password = '%s'" % secret)[0]
        self.assertNotIn(secret, f["match"])


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = gen_sample.build(os.path.join(self.tmp.name, "r"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_sample_scan(self):
        f, scanned, skipped = scan_path(self.root)
        self.assertEqual(skipped, 1)
        self.assertEqual(scanned, 6)
        found = {x["rule"] for x in f}
        for r in ("aws-access-key", "github-token", "slack-token", "google-api-key",
                  "stripe-live-key", "private-key", "jwt", "db-url-password", "hardcoded-password"):
            self.assertIn(r, found)
        self.assertEqual(f[0]["severity"], "critical")

    def test_skips_git_dir(self):
        os.makedirs(os.path.join(self.root, ".git"))
        with open(os.path.join(self.root, ".git", "x"), "w") as fh:
            fh.write("password = 'k9Xv2LmQ8pZr'")
        before, _, _ = scan_path(self.root)
        self.assertFalse(any(x["path"].startswith(".git") for x in before))

    def test_summary_and_dashboard(self):
        rep = summarize(*scan_path(self.root))
        self.assertEqual(rep["total_findings"], len(rep["findings"]))
        page = render_dashboard(rep, "t")
        self.assertIn("theme-toggle", page)
        self.assertIn("Secretscan", page)

    def test_cli_fail_on(self):
        self.assertEqual(scan.main([self.root, "--fail-on", "critical"]), 1)
        clean = os.path.join(self.tmp.name, "clean")
        os.makedirs(clean)
        with open(os.path.join(clean, "a.txt"), "w") as fh:
            fh.write("hello\n")
        self.assertEqual(scan.main([clean, "--fail-on", "medium"]), 0)


if __name__ == "__main__":
    unittest.main()
