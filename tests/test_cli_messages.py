"""The words and wiring of mail-security-auditor's own usage errors (the shared parser's are in test_errant_parser.py):
every message with its exit code on stderr and nothing on stdout. No network: audit_domain is stubbed."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mail_audit as ma  # noqa: E402


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = ma.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class TestMessages(unittest.TestCase):
    def test_resolver_unreachable(self):
        with mock.patch.object(ma, "_main", side_effect=ma.ResolverUnreachable("no resolver answered")):
            rc, out, err = run(["example.com"])
        self.assertEqual((rc, out), (3, ""))
        self.assertEqual(err, "mail-security-auditor: error: no resolver answered (check the resolver addresses, or "
                              "pass a reachable one with --resolver IP[:PORT])\n")

    def test_cannot_write_html(self):
        target = os.path.join(tempfile.mkdtemp(), "no-such-dir", "r.html")
        with mock.patch.object(ma, "audit_domain", return_value={"domain": "example.com"}):
            rc, out, err = run(["example.com", "--html", target, "--fail-on", "never"])
        self.assertEqual((rc, out), (3, ""))
        self.assertEqual(err, "mail-security-auditor: error: cannot write --html %s: No such file or directory "
                              "(check that the directory exists and is writable)\n" % target)


class TestWiring(unittest.TestCase):
    def _run_with_stub(self, argv):
        seen = []

        def stub(domain, selectors, smtp):
            seen.append((domain, dict(ma._DNS_STATS)))
            return {"domain": domain}
        old = dict(ma._DNS_STATS)
        ma._DNS_STATS.update(ok=7, err=9)
        try:
            with mock.patch.object(ma, "audit_domain", side_effect=stub), \
                    mock.patch.object(ma, "render_html", return_value="<html></html>"):
                res = run(argv)
        finally:
            ma._DNS_STATS.clear()
            ma._DNS_STATS.update(old)
        return res, seen

    def test_dns_counters_start_at_zero_and_domains_are_cleaned(self):
        (rc, out, err), seen = self._run_with_stub([" Example.com. ", "BoxX.", "--fail-on", "never", "-q"])
        self.assertEqual(rc, 0)
        self.assertEqual([s[0] for s in seen], ["Example.com", "BoxX"])
        self.assertEqual(seen[0][1], {"ok": 0, "err": 0})

    def test_html_note_goes_to_stderr_with_json_and_stdout_without(self):
        target = os.path.join(tempfile.mkdtemp(), "r.html")
        (rc, out, err), _ = self._run_with_stub(["example.com", "--json", "--fail-on", "never", "--html", target])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "HTML report written to %s\n" % target)
        self.assertTrue(out.lstrip().startswith("{"))
        self.assertTrue(os.path.exists(target))


if __name__ == "__main__":
    unittest.main()
