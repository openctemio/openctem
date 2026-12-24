#!/usr/bin/env python3
"""Unit tests of firstday.py (run by selftest.sh with SNIPPETS set to a
directory render-snippets wrote from this tree)."""

import base64
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import firstday  # noqa: E402

SNIPPETS = os.environ.get("SNIPPETS", "")
ARGS = "--yes --host 192.0.2.10 --admin-email admin@example.com --backup-admin-email bg@example.com --no-sensor"


def snippet(*parts):
    with open(os.path.join(SNIPPETS, *parts)) as f:
        return f.read()


@unittest.skipUnless(SNIPPETS, "SNIPPETS is not set (selftest.sh sets it)")
class InstallScript(unittest.TestCase):
    def setUp(self):
        self.block = snippet("install", "one-command.sh")

    def test_release_mode_keeps_the_block(self):
        out = firstday.install_script(self.block, "release", "", ARGS)
        self.assertIn(firstday.RELEASE_URL, out)
        self.assertIn("verify-blob checksums-sha256.txt", out)
        self.assertIn("checksums-sha256.txt.sigstore.json", out)
        self.assertTrue(out.rstrip().endswith("./install.sh " + ARGS))
        # Everything but the appended flags is the published block.
        self.assertEqual(out.replace("set -euo pipefail\n", "", 1).replace(" " + ARGS, ""), self.block)

    def test_local_mode_downloads_here_and_keeps_the_checksum(self):
        out = firstday.install_script(self.block, "local", "http://192.0.2.1:28080", ARGS)
        self.assertIn("u=http://192.0.2.1:28080", out)
        self.assertNotIn("github.com/openctemio/openctem/releases", out)
        self.assertNotIn("verify-blob", out)
        self.assertNotIn("sigstore.json", out)
        self.assertIn("sha256sum --ignore-missing -c checksums-sha256.txt &&", out)
        self.assertIn('tar -xzf "openctem-compose-$v.tar.gz"', out)

    def test_a_changed_block_is_refused(self):
        broken = {
            "installer renamed": self.block.replace("./install.sh", "./setup.sh"),
            "no checksum step": self.block.replace("sha256sum --ignore-missing -c checksums-sha256.txt &&\n", ""),
            "unrendered": re.sub(r"^v=v\S+", "v={{.Version}}", self.block, flags=re.M),
            "another download": self.block.replace("releases/download", "archive"),
        }
        for name, b in broken.items():
            for mode in ("release", "local"):
                with self.subTest(name=name, mode=mode), self.assertRaises(firstday.BlockError):
                    firstday.install_script(b, mode, "http://192.0.2.1:1", ARGS)

    def test_install_arguments_are_plain(self):
        with self.assertRaises(firstday.BlockError):
            firstday.install_script(self.block, "release", "", ARGS + "; rm -rf /")


@unittest.skipUnless(SNIPPETS, "SNIPPETS is not set (selftest.sh sets it)")
class Command(unittest.TestCase):
    def test_docs_commands_pass(self):
        for variant, ca in (("console", False), ("private-ca", True)):
            for purpose, private in (("internet", False), ("internal", True), ("both", True)):
                with self.subTest(variant=variant, purpose=purpose):
                    cmd = snippet("sensor", variant, purpose, "docker.sh")
                    self.assertEqual(firstday.check_command(cmd, firstday.SNIPPET_API_URL, firstday.SNIPPET_CODE,
                                                            private, ca), [])

    def test_host_variant_has_no_code(self):
        cmd = snippet("sensor", "host", "internal", "docker.sh")
        self.assertEqual(firstday.check_command(cmd, firstday.SNIPPET_API_URL, None, True, False), [])

    def test_breaks_are_found(self):
        good = snippet("sensor", "private-ca", "internal", "docker.sh")
        cases = {
            "unrendered": good.replace("ABCD-2345", "{{.PairingCode}}"),
            "no value": good.replace("ABCD-2345", "<no value>"),
            "no private switch": good.replace("-e SENSOR_ALLOW_PRIVATE_TARGETS=1 \\\n", ""),
            "no pin": good.replace("SENSOR_CA_SHA256", "SENSOR_CA_DIGEST"),
            "hardening": good.replace("--cap-drop ALL ", ""),
            "other platform": good.replace(firstday.SNIPPET_API_URL, "https://other.example.com"),
            "shell": good.replace("docker run -d", "docker run -d '"),
        }
        for name, cmd in cases.items():
            with self.subTest(name=name):
                self.assertNotEqual(firstday.check_command(cmd, firstday.SNIPPET_API_URL, firstday.SNIPPET_CODE,
                                                           True, True), [])

    def test_normalize_maps_run_values_back(self):
        good = snippet("sensor", "private-ca", "internal", "docker.sh")
        run = good.replace(firstday.SNIPPET_API_URL, "https://192.0.2.10").replace(firstday.SNIPPET_CODE, "WXYZ-6789")
        run = run.replace("MIICBTCC", "MIIBxyzz")  # another CA
        self.assertEqual(firstday.normalize_command(run, "https://192.0.2.10", "WXYZ-6789"),
                         firstday.normalize_command(good, firstday.SNIPPET_API_URL, firstday.SNIPPET_CODE))
        changed = run.replace("--read-only", "--read-only --privileged")
        self.assertNotEqual(firstday.normalize_command(changed, "https://192.0.2.10", "WXYZ-6789"),
                            firstday.normalize_command(good, firstday.SNIPPET_API_URL, firstday.SNIPPET_CODE))


class Run(unittest.TestCase):
    # The first scan's run as the API returned it in a local run (trimmed).
    OBSERVED = {
        "status": "partial",
        "scan_run_steps": [
            {"step_key": "http", "tool": "httpx", "status": "completed"},
            {"step_key": "screenshots", "status": "skipped",
             "skip_reason": "available when a tool that runs capture.screenshot is installed"},
            {"step_key": "crawl", "status": "skipped",
             "skip_reason": "this step runs at Deep depth or deeper, and the scan runs at Standard depth"},
            {"step_key": "templates", "tool": "nuclei", "status": "partial", "error_code": "COVERAGE_GAPS"},
        ],
        "tasks": [{"coverage_gaps": [{"host": "192.0.2.20", "reason": "slots_full"},
                                     {"host": "192.0.2.20:8080", "reason": "breaker_open", "cause": "tls_failed"}]}],
    }

    def test_the_observed_first_scan_is_expected(self):
        reasons, unexpected = firstday.classify_run(self.OBSERVED)
        self.assertEqual(len(reasons), 5)
        self.assertEqual(unexpected, [])

    def test_step_seconds(self):
        self.assertEqual(firstday.step_seconds(
            {"started_at": "2026-01-02T10:00:00.5Z", "completed_at": "2026-01-02T10:00:42.5Z"}), 42)
        self.assertIsNone(firstday.step_seconds({"status": "skipped"}))
        self.assertIsNone(firstday.step_seconds({"started_at": None, "completed_at": None}))

    def test_other_reasons_fail(self):
        import copy
        cases = {
            "failed step": ("scan_run_steps", {"step_key": "x", "status": "failed", "error_code": "TIMEOUT"}),
            "skipped by policy": ("scan_run_steps", {"step_key": "x", "status": "skipped", "skip_reason": "denied by policy"}),
        }
        for name, (key, extra) in cases.items():
            with self.subTest(name=name):
                r = copy.deepcopy(self.OBSERVED)
                r[key].append(extra)
                self.assertEqual(len(firstday.classify_run(r)[1]), 1)
        r = copy.deepcopy(self.OBSERVED)
        r["tasks"][0]["coverage_gaps"].append({"host": "192.0.2.20", "reason": "blocked"})
        r["tasks"][0]["skipped_targets"] = [{"target": "192.0.2.20", "reason": "denied_by_policy"}]
        self.assertEqual(len(firstday.classify_run(r)[1]), 2)
        self.assertEqual(len(firstday.classify_run({"status": "partial"})[1]), 1)
        self.assertEqual(firstday.classify_run({"status": "completed"}), ([], []))


class Helpers(unittest.TestCase):
    def test_totp_rfc6238_vector(self):
        # RFC 6238 appendix B, SHA-1, T=59: 94287082 (8 digits) -> 287082.
        secret = base64.b32encode(b"12345678901234567890").decode()  # the RFC key
        self.assertEqual(firstday.totp(secret, 59), "287082")

    def test_the_tunnel_keeps_the_name(self):
        # A server that is not TLS is enough: the connection goes to the
        # tunnel's address, whatever the URL's name resolves to.
        import socket
        import ssl
        import threading
        import urllib.error
        import urllib.request
        srv = socket.create_server(("127.0.0.1", 0))
        hello = []

        def serve():
            c, _ = srv.accept()
            hello.append(c.recv(4096))
            c.close()
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        opener = urllib.request.build_opener(
            firstday.https_handler(ssl.create_default_context(), "127.0.0.1:%d" % srv.getsockname()[1]))
        with self.assertRaises((urllib.error.URLError, OSError)):
            opener.open("https://console.example.test:8443/login", timeout=5)
        t.join(5)
        srv.close()
        self.assertIn(b"console.example.test", hello[0])  # the TLS name of the URL

    def test_a_console_change_needs_its_origin_and_token(self):
        class Console:
            base = "https://localhost:8443"
            checks_origin = True

            def call(self, method, path, body, headers):
                if "X-CSRF-Token" in headers and not headers["X-CSRF-Token"]:
                    raise firstday.HTTPError(method, path, 403, '{"error":{"code":"CSRF_INVALID"}}')
                if "Origin" in headers and self.checks_origin:
                    raise firstday.HTTPError(method, path, 403, '{"error":{"code":"CSRF_INVALID"}}')

        class Checks:
            def __init__(self):
                self.got = []

            def check(self, name, ok, value=None):
                self.got.append(ok)

        j = Checks()
        firstday.refused_changes(j, Console(), {})
        self.assertEqual(j.got, [True, True])
        j, c = Checks(), Console()
        c.checks_origin = False
        firstday.refused_changes(j, c, {})
        self.assertEqual(j.got, [True, False])

    def test_code_approval_sends_the_code(self):
        fp = "880 · carpet · quill · reef"
        view = {"id": "p1", "organization_id": "o1", "fingerprint_choices": [fp]}
        body = firstday.code_approval(view, "VFDS-7NYN", fp, "one-line-classic", "t1")
        self.assertEqual((body["code"], body["organization_id"]), ("VFDS-7NYN", "o1"))
        self.assertEqual(firstday.code_approval({"id": "p1"}, "VFDS-7NYN", fp, "n", "t1")["organization_id"], "t1")

    def test_one_line_command(self):
        ok = ("docker run --rm ghcr.io/openctemio/sensor:v0.45.0@sha256:" + "a" * 64 +
              " install https://192.0.2.10 --join acme.AbC | sh")
        self.assertEqual(firstday.ONE_LINE.match(ok).groups(), ("v0.45.0", "https://192.0.2.10"))
        for bad in (ok.replace("@sha256:" + "a" * 64, ""), ok.replace(" | sh", ""), ok.replace("https:", "http:"), ""):
            self.assertIsNone(firstday.ONE_LINE.match(bad))
        self.assertEqual(firstday.CODE_RE.search("  Code:        K7QM-4ZTD").group(1), "K7QM-4ZTD")

    def test_pick_fingerprint(self):
        view = {"fingerprint_choices": ["1 a b c", "512 tiger violet anchor", "7 d e f"]}
        self.assertEqual(firstday.pick_fingerprint(view, "512 Tiger  violet-anchor"), "512 tiger violet anchor")
        self.assertEqual(firstday.pick_fingerprint(view, "9 x y z"), "")

    def test_credentials_file(self):
        # bootstrap-admin -print-secrets, as install.sh --credentials-file writes it.
        text = ("=== Administrator created ===\n  ID:       1\n  Name:     admin-1\n"
                "  Email:    admin-1@example.com\n  Role:     super_admin\n  Password: Tmp-aaa111\n\n"
                "=== Break-glass administrator created ===\n  ID:       2\n  Name:     bg-1\n"
                "  Email:    bg-1@example.com\n  Role:     super_admin\n  Type:     break-glass\n"
                "  Password: Tmp-bbb222\n\nAdmin console (browser): open https://192.0.2.10:8443 and sign in "
                "with the email and\ntemporary password, then change the password.\n")
        self.assertEqual(firstday.parse_credentials(text),
                         {"admin-1@example.com": "Tmp-aaa111", "bg-1@example.com": "Tmp-bbb222"})


if __name__ == "__main__":
    unittest.main()
