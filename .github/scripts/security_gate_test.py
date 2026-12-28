#!/usr/bin/env python3
"""Tests for security_gate.py. Run: python3 .github/scripts/security_gate_test.py"""

from __future__ import annotations

import datetime
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import security_gate as sg  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[2]
CONFIG = sg.load_config((ROOT / ".github/security-paths.yml").read_text())


def patch(*added: str, start: int = 10) -> str:
    return f"@@ -{start},1 +{start},{len(added) + 1} @@\n context\n" + "\n".join("+" + a for a in added)


def F(name: str, *added: str, status: str = "modified", deletions: int = 0, prev: str | None = None) -> sg.ChangedFile:
    return sg.ChangedFile(name, status, deletions, patch(*added) if added else "", prev)


class GlobTest(unittest.TestCase):
    def test_semantics(self):
        m = lambda g, p: bool(sg.glob_to_regex(g).match(p))  # noqa: E731
        self.assertTrue(m("server/pkg/httpsec/**", "server/pkg/httpsec/ssrf.go"))
        self.assertTrue(m("server/pkg/httpsec/**", "server/pkg/httpsec/sub/x.go"))
        self.assertFalse(m("server/pkg/httpsec/**", "server/pkg/httpsecure/x.go"))
        self.assertTrue(m("**/Dockerfile*", "Dockerfile"))
        self.assertTrue(m("**/Dockerfile*", "server/Dockerfile.seed"))
        self.assertFalse(m("web/src/features/*/actions/**", "web/src/features/a/b/actions/x.ts"))
        self.assertTrue(m("web/src/features/*/actions/**", "web/src/features/auth/actions/x.ts"))
        self.assertFalse(m("server/internal/infra/http/handler/*auth*.go", "server/internal/infra/http/handler/x/auth.go"))
        self.assertFalse(m("a/b.go", "a/b.go.orig"))


class ConfigTest(unittest.TestCase):
    def test_repo_config_parses_and_has_ackers(self):
        self.assertIn("0xmanhnv", CONFIG["ackers"])
        self.assertGreater(len(sg.categories(CONFIG)), 5)

    def test_every_pattern_matches_a_tracked_file(self):
        # A typo in the list silently exempts a path; fail instead.
        files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
        for cat, globs in CONFIG.items():
            if cat == "ackers":
                continue
            for g in globs:
                rx = sg.glob_to_regex(g)
                self.assertTrue(any(rx.match(f) for f in files), f"{cat}: {g} matches no tracked file")

    def test_every_sign_in_file_is_listed(self):
        # Sign-in code is spread over handlers, repositories, domain packages
        # and the web callbacks: a new file must not slip past the list.
        named = re.compile(
            r"(?:^|[/_-])(?:sso|ssochange|saml|samlprovider|scim|scimtoken|scimgroup|oidc|idp|breakglass|"
            r"platformsociallogin|identityprovider|identity_provider|useridentity|user_identity|identity_link|"
            r"verifieddomain|verified_domain|refresh_token)(?=[/_.-])")
        web_routes = re.compile(r"web/src/app/auth/.+\.ts")
        server = re.compile(r"server/(?:internal|pkg)/.+\.go")
        # Named after sign-in, but not part of it.
        other = {
            "server/internal/app/cirun/require_oidc.go",  # pipeline identity policy
        }
        files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split("\n")
        removal_only = [sg.glob_to_regex(g) for g in CONFIG["removal-only"]]
        checked = [f for f in files
                   if ((server.fullmatch(f) and named.search(f)) or web_routes.fullmatch(f))
                   and f not in other and not any(p.match(f) for p in removal_only)]
        self.assertGreater(len(checked), 40)
        missing = [f for f in checked if not sg.classify([F(f)], CONFIG)]
        self.assertEqual(missing, [], "add these to .github/security-paths.yml")

    def test_rejects_unsupported_syntax(self):
        with self.assertRaises(ValueError):
            sg.load_config("ackers:\n  - a\nx: [1, 2]\n")
        with self.assertRaises(ValueError):
            sg.load_config("cat:\n  - a\n")  # no ackers
        with self.assertRaises(ValueError):
            sg.load_config("ackers:\n  - a\nackers:\n  - b\n")

    def test_codeowners_in_sync(self):
        text = (ROOT / ".github/CODEOWNERS").read_text()
        self.assertEqual(sg.splice_codeowners(text, sg.codeowners_block(CONFIG)), text,
                         "run: python3 .github/scripts/security_gate.py codeowners --write")

    def test_splice_is_idempotent(self):
        block = sg.codeowners_block(CONFIG)
        once = sg.splice_codeowners("* @x\n", block)
        self.assertEqual(sg.splice_codeowners(once, block), once)
        self.assertNotIn("removal-only", block)
        self.assertNotIn("# ackers", block)


class ClassifyTest(unittest.TestCase):
    def test_sensitive_and_plain(self):
        hits = sg.classify([F("server/internal/infra/http/middleware/csrf.go"), F("web/src/app/page.tsx")], CONFIG)
        self.assertEqual(hits, {"authn-authz": ["server/internal/infra/http/middleware/csrf.go"]})
        self.assertEqual(sg.classify([F("server/internal/app/asset/service.go"), F("README.md")], CONFIG), {})

    def test_added_test_does_not_count_weakened_test_does(self):
        added = F("server/internal/infra/http/middleware/new_test.go", "func TestX(t *testing.T) {}", status="added")
        self.assertEqual(sg.classify([added], CONFIG), {})
        weakened = F("server/internal/infra/http/middleware/csrf_test.go", deletions=3)
        self.assertIn("authn-authz", sg.classify([weakened], CONFIG))
        removed = F("server/internal/infra/http/middleware/csrf_test.go", status="removed", deletions=40)
        self.assertIn("authn-authz", sg.classify([removed], CONFIG))

    def test_guard_list_addition_is_not_sensitive_removal_is(self):
        self.assertEqual(sg.classify([F("server/tools/lint/tenantsql/tenant_tables.txt", "new_table")], CONFIG), {})
        self.assertIn("tenant-isolation",
                      sg.classify([F("server/tools/lint/tenantsql/tenant_tables.txt", deletions=1)], CONFIG))

    def test_rename_out_of_a_sensitive_path_counts(self):
        f = F("server/internal/app/asset/x.go", status="renamed", prev="server/pkg/httpsec/ssrf.go")
        self.assertIn("outbound-ssrf", sg.classify([f], CONFIG))

    def test_workflow_and_gate_files_are_sensitive(self):
        for name in (".github/workflows/security-gate.yml", ".github/security-paths.yml",
                     ".github/scripts/security_gate.py", ".github/CODEOWNERS"):
            self.assertIn("ci-release", sg.classify([F(name)], CONFIG), name)


class ReviewTest(unittest.TestCase):
    def rules(self, name: str, *lines: str) -> set[str]:
        return {f.rule for f in sg.review([F(name, *lines)])[0]}

    def test_high_rules_fire(self):
        cases = {
            "GO-TLS-NOVERIFY": ("server/internal/x.go", "tls.Config{InsecureSkipVerify: true}"),
            "JWT-UNVERIFIED": ("server/pkg/jwt/x.go", "tok, _, err := p.ParseUnverified(s, c)"),
            "GHA-PR-TARGET": (".github/workflows/x.yml", "  pull_request_target:"),
            "GHA-WRITE-ALL": (".github/workflows/x.yml", "permissions: write-all"),
            "GHA-UNPINNED": (".github/workflows/x.yml", "      - uses: actions/checkout@v4"),
            "GHA-INJECTION": (".github/workflows/x.yml", "        run: echo \"${{ github.event.pull_request.title }}\""),
            "WEB-RAW-HTML": ("web/src/components/x.tsx", "<div dangerouslySetInnerHTML={{ __html: s }} />"),
            "WEB-EVAL": ("web/src/lib/x.ts", "const f = new Function(src)"),
            "SQL-RLS-OFF": ("server/migrations/000001_x.up.sql", "ALTER TABLE assets DISABLE ROW LEVEL SECURITY;"),
        }
        for rule, (name, line) in cases.items():
            findings = sg.review([F(name, line)])[0]
            self.assertIn(rule, {f.rule for f in findings}, rule)
            self.assertEqual({f.severity for f in findings if f.rule == rule}, {"HIGH"}, rule)

    def test_negatives(self):
        self.assertEqual(self.rules(".github/workflows/x.yml",
                                    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
                                    "      - uses: ./.github/actions/setup",
                                    "        run: echo \"$TITLE\""), set())
        self.assertEqual(self.rules("server/internal/x_test.go", "InsecureSkipVerify: true"), set())
        self.assertEqual(self.rules("server/internal/x.go", "// InsecureSkipVerify: true is never allowed"), set())
        self.assertEqual(self.rules("web/src/x.test.tsx", "dangerouslySetInnerHTML"), set())
        self.assertEqual(self.rules("server/migrations/000001_x.down.sql", "DROP POLICY p ON t;"), set())
        self.assertEqual(self.rules("server/pkg/httpsec/ssrf.go", "c := &http.Client{}"), set())
        self.assertEqual(self.rules("docs/x.md", "InsecureSkipVerify: true"), set())

    def test_waiver_on_the_same_line(self):
        line = "tls.Config{InsecureSkipVerify: true} // security-review: allow GO-TLS-NOVERIFY loopback probe"
        self.assertEqual(self.rules("server/internal/x.go", line), set())
        other = "tls.Config{InsecureSkipVerify: true} // security-review: allow GO-EXEC wrong rule"
        self.assertEqual(self.rules("server/internal/x.go", other), {"GO-TLS-NOVERIFY"})

    def test_content_rules_mark_sensitive_without_a_finding(self):
        r = sg.Result(1)
        r.findings, _ = sg.review([F("server/migrations/000002_x.up.sql", "INSERT INTO role_permissions (role_id, permission_id)")])
        self.assertTrue(r.sensitive)
        self.assertEqual(r.high, [])
        r.findings, _ = sg.review([F("server/migrations/000002_x.up.sql", "INSERT INTO permissions (id) VALUES ('a:b');")])
        self.assertFalse(r.sensitive)

    def test_line_numbers(self):
        p = "@@ -1,3 +1,4 @@\n a\n-b\n+c\n+d\n e\n@@ -20,1 +21,2 @@\n x\n+y"
        self.assertEqual(list(sg.added_lines(p)), [(2, "c"), (3, "d"), (22, "y")])

    def test_missing_patch_is_reported_unreviewed(self):
        f = sg.ChangedFile("server/internal/big.go", "modified", 0, None)
        self.assertEqual(sg.review([f])[1], ["server/internal/big.go"])


class VerdictTest(unittest.TestCase):
    def test_matrix(self):
        r = sg.Result(1)
        self.assertTrue(r.passed)  # not sensitive
        r.hits = {"authn-authz": ["x"]}
        self.assertFalse(r.passed)  # sensitive, no ack
        r.acked = True
        self.assertTrue(r.passed)
        r.alerts = [{"number": 1}]
        self.assertFalse(r.passed)  # new high alert
        r.alerts = []
        r.findings = [sg.Finding("GO-TLS-NOVERIFY", "HIGH", "x.go", 1, "m", "e")]
        self.assertFalse(r.passed)  # HIGH diff finding
        r.findings = [sg.Finding("GO-EXEC", "MEDIUM", "x.go", 1, "m", "e")]
        self.assertTrue(r.passed)  # MEDIUM does not block

    def test_merge_group_ref(self):
        self.assertEqual(sg.merge_group_pr("refs/heads/gh-readonly-queue/develop/pr-1234-0123abcd"), 1234)
        with self.assertRaises(RuntimeError):
            sg.merge_group_pr("refs/heads/develop")


class DigestTest(unittest.TestCase):
    def digest(self, *files: sg.ChangedFile) -> str:
        files_ = list(files)
        findings, _ = sg.review(files_)
        return sg.sensitive_digest(files_, CONFIG, findings)

    def test_context_and_position_do_not_count(self):
        a = sg.ChangedFile("server/pkg/httpsec/ssrf.go", patch="@@ -10,2 +10,3 @@\n ctx\n+x := 1\n ctx2")
        b = sg.ChangedFile("server/pkg/httpsec/ssrf.go", patch="@@ -40,2 +52,3 @@\n other\n+x := 1\n other2")
        self.assertEqual(self.digest(a), self.digest(b))

    def test_changed_line_counts(self):
        a = sg.ChangedFile("server/pkg/httpsec/ssrf.go", patch=patch("x := 1"))
        b = sg.ChangedFile("server/pkg/httpsec/ssrf.go", patch=patch("x := 2"))
        self.assertNotEqual(self.digest(a), self.digest(b))

    def test_plain_files_do_not_count_new_sensitive_files_do(self):
        s = sg.ChangedFile("server/pkg/httpsec/ssrf.go", patch=patch("x := 1"))
        plain = sg.ChangedFile("web/src/app/page.tsx", patch=patch("y"))
        self.assertEqual(self.digest(s), self.digest(s, plain))
        mig = sg.ChangedFile("server/migrations/000999_x.up.sql", status="added", patch=patch("GRANT SELECT ON t TO app;"))
        self.assertNotEqual(self.digest(s), self.digest(s, mig))

    def test_renumbered_migration_keeps_the_digest_reordered_ones_do_not(self):
        s = sg.ChangedFile("server/pkg/httpsec/ssrf.go", patch=patch("x := 1"))
        mig = lambda n, name, body: sg.ChangedFile(f"server/migrations/{n}_{name}.up.sql", status="added",  # noqa: E731
                                                   patch=patch(body))
        before = self.digest(s, mig("003389", "finding_a", "GRANT a;"), mig("003390", "finding_b", "GRANT b;"))
        renumbered = self.digest(s, mig("003410", "finding_a", "GRANT a;"), mig("003411", "finding_b", "GRANT b;"))
        reordered = self.digest(s, mig("003411", "finding_a", "GRANT a;"), mig("003410", "finding_b", "GRANT b;"))
        edited = self.digest(s, mig("003410", "finding_a", "GRANT all;"), mig("003411", "finding_b", "GRANT b;"))
        self.assertEqual(before, renumbered)
        self.assertNotEqual(before, reordered)
        self.assertNotEqual(before, edited)
        self.assertEqual(sg.stable_path("server/migrations/003410_finding_a.up.sql"), "server/migrations/#_finding_a.up.sql")
        self.assertEqual(sg.stable_path("server/pkg/v2_x.go"), "server/pkg/v2_x.go")

    def test_missing_patch_uses_the_blob(self):
        a = sg.ChangedFile("server/pkg/httpsec/ssrf.go", patch=None, sha="a" * 40)
        b = sg.ChangedFile("server/pkg/httpsec/ssrf.go", patch=None, sha="b" * 40)
        self.assertNotEqual(self.digest(a), self.digest(b))


class FakeGitHub:
    """Serves canned API responses and records writes."""

    def __init__(self, routes: dict[str, object]):
        self.routes, self.writes = routes, []

    def request(self, method, path, body=None, ok404=False):
        if method != "GET":
            self.writes.append((method, path, body))
            return None, ""
        key, _, query = path.split("/repos/o/r/", 1)[-1].partition("?")
        ref = [q for q in query.split("&") if q.startswith("ref=")]
        key += "?" + ref[0] if ref else ""
        if key not in self.routes:
            if ok404:
                return None, ""
            raise RuntimeError(f"unexpected GET {key}")
        return self.routes[key], ""


class GateTest(unittest.TestCase):
    def run_gate(self, event_name, event, routes):
        fake = FakeGitHub(routes)
        with tempfile.TemporaryDirectory() as d:
            ev = pathlib.Path(d, "event.json")
            ev.write_text(json.dumps(event))
            env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "t", "GITHUB_EVENT_NAME": event_name,
                   "GITHUB_EVENT_PATH": str(ev), "SECURITY_PATHS": str(ROOT / ".github/security-paths.yml"),
                   "GITHUB_STEP_SUMMARY": str(pathlib.Path(d, "summary.md")), "INTEGRATION_BRANCH": "develop"}
            with mock.patch.dict(os.environ, env, clear=False), \
                    mock.patch.object(sg.GitHub, "request", lambda self, *a, **k: fake.request(*a, **k)), \
                    mock.patch("builtins.print"):
                code = sg.cmd_gate()
        return code, fake

    def pr(self, labels=(), head_repo="o/r", base="develop", head_ref="feature/x"):
        return {"number": 7, "changed_files": 1, "labels": [{"name": n} for n in labels],
                "head": {"sha": "d" * 40, "ref": head_ref, "repo": {"full_name": head_repo}},
                "base": {"ref": base}}

    ACTIVITY = "activity?ref=refs%2Fheads%2Ffeature%2Fx"

    @staticmethod
    def push(after, at="2026-10-25T00:50:00Z", ref="refs/heads/feature/x", kind="push"):
        """One entry of the head branch's push log (GitHub's server time)."""
        return {"activity_type": kind, "after": after, "before": "0" * 40, "ref": ref, "timestamp": at,
                "actor": {"login": "0xmanhnv"}}

    def at_label(self, head):
        """A push log whose tip at the label time (01:00:00) is `head`."""
        return [self.push(head)]

    def routes(self, pr, files, events=(), pushes=None):
        return {"pulls/7": pr, "pulls/7/files": files, "issues/7/events": list(events),
                "issues/7/comments": [], "commits/" + "d" * 40 + "/check-runs": {"check_runs": []},
                self.ACTIVITY: self.at_label("d" * 40) if pushes is None else pushes,
                "rules/branches/develop": []}

    SENSITIVE = [{"filename": "server/pkg/httpsec/ssrf.go", "status": "modified", "deletions": 1, "patch": patch("x := 1")}]
    PLAIN = [{"filename": "web/src/app/page.tsx", "status": "modified", "deletions": 0, "patch": patch("x")}]
    ACK_BY_OWNER = [{"event": "labeled", "label": {"name": "security-ack"}, "actor": {"login": "0xmanhnv"},
                     "created_at": "2026-10-25T01:00:00Z"}]

    def test_plain_pr_passes_without_comment(self):
        code, fake = self.run_gate("pull_request", {"pull_request": {"number": 7}}, self.routes(self.pr(), self.PLAIN))
        self.assertEqual(code, 0)
        self.assertEqual(fake.writes, [])

    def test_sensitive_without_ack_blocks_labels_and_comments(self):
        code, fake = self.run_gate("pull_request", {"pull_request": {"number": 7}}, self.routes(self.pr(), self.SENSITIVE))
        self.assertEqual(code, 1)
        self.assertIn(("POST", "issues/7/labels", {"labels": ["security-sensitive"]}), fake.writes)
        self.assertTrue(any(m == "POST" and p == "issues/7/comments" for m, p, _ in fake.writes))

    def test_sensitive_with_owner_ack_passes(self):
        routes = self.routes(self.pr(labels=("security-sensitive", "security-ack")), self.SENSITIVE, self.ACK_BY_OWNER)
        code, _ = self.run_gate("pull_request", {"pull_request": {"number": 7}}, routes)
        self.assertEqual(code, 0)

    def test_ack_by_someone_else_does_not_count(self):
        events = [{"event": "labeled", "label": {"name": "security-ack"}, "actor": {"login": "someone"}}]
        routes = self.routes(self.pr(labels=("security-ack",)), self.SENSITIVE, events)
        code, _ = self.run_gate("pull_request", {"pull_request": {"number": 7}}, routes)
        self.assertEqual(code, 1)

    def test_new_high_alert_blocks_even_with_ack(self):
        routes = self.routes(self.pr(labels=("security-ack",)), self.SENSITIVE, self.ACK_BY_OWNER)
        routes["code-scanning/alerts?ref=refs/pull/7/merge"] = [
            {"number": 9, "rule": {"security_severity_level": "high"}},
            {"number": 3, "rule": {"security_severity_level": "critical"}}]
        routes["code-scanning/alerts?ref=refs/heads/develop"] = [{"number": 3}]  # pre-existing on develop
        code, _ = self.run_gate("pull_request", {"pull_request": {"number": 7}}, routes)
        self.assertEqual(code, 1)

    # Which commit the ack covers comes from GitHub's own records: the
    # `labeled` event and the head branch's push log. Comments, commit dates
    # and workflow runs never count.

    SYNC = {"action": "synchronize", "before": "a", "after": "h", "pull_request": {"number": 7}}

    def run_carried(self, covers, files=None, pushes=None, events=None, comments=None,
                    event_name="pull_request", event=None, rules=None, merges_only=False):
        """An ack given on commit a...a, the head is now d...d."""
        pr = self.pr(labels=("security-sensitive", "security-ack"))
        pr["base"]["sha"] = "b" * 40
        routes = self.routes(pr, files or self.SENSITIVE, self.ACK_BY_OWNER if events is None else events,
                             pushes=[self.push("d" * 40, "2026-10-25T01:05:00Z"), self.push("a" * 40)]
                             if pushes is None else pushes)
        if comments is not None:
            routes["issues/7/comments"] = comments
        if rules is not None:
            routes["rules/branches/develop"] = rules
        asked = []

        def still_covers(gitdir, base_sha, acked, head_sha, config, env=None):
            asked.append((acked, base_sha, head_sha))
            return covers
        with mock.patch.object(sg, "fetch_pr_commits", lambda *a: None), \
                mock.patch.object(sg, "ack_still_covers", still_covers), \
                mock.patch.object(sg, "only_base_merges", lambda *a, **k: merges_only):
            code, fake = self.run_gate(event_name, event or self.SYNC, routes)
        return code, fake, asked

    DROPPED = ("DELETE", "issues/7/labels/security-ack", None)

    def test_ack_on_the_current_head_keeps_it_without_git(self):
        code, fake, asked = self.run_carried(False, pushes=self.at_label("d" * 40))
        self.assertEqual((code, asked), (0, []))
        self.assertNotIn(self.DROPPED, fake.writes)

    def test_ack_label_event_passes_without_reading_runs(self):
        routes = self.routes(self.pr(labels=("security-ack",)), self.SENSITIVE, self.ACK_BY_OWNER)
        del routes[self.ACTIVITY]
        del routes["rules/branches/develop"]
        event = {"action": "labeled", "label": {"name": "security-ack"}, "sender": {"login": "0xmanhnv"},
                 "pull_request": {"number": 7, "head": {"sha": "d" * 40}}}
        code, fake = self.run_gate("pull_request", event, routes)
        self.assertEqual(code, 0)
        posted = [b["body"] for m, p, b in fake.writes if m == "POST" and p == "issues/7/comments"]
        self.assertEqual(len(posted), 1)
        self.assertNotIn("security-gate:ack", posted[0])  # nothing to read back

    def test_label_event_on_an_older_head_is_checked_like_a_carried_ack(self):
        event = {"action": "labeled", "label": {"name": "security-ack"}, "sender": {"login": "0xmanhnv"},
                 "pull_request": {"number": 7, "head": {"sha": "a" * 40}}}
        code, fake, asked = self.run_carried(False, event=event)
        self.assertEqual((code, len(asked)), (1, 1))
        self.assertIn(self.DROPPED, fake.writes)

    def test_carried_ack_kept_when_git_confirms(self):
        code, fake, asked = self.run_carried(True)
        self.assertEqual(code, 0)
        self.assertEqual(asked, [("a" * 40, "b" * 40, "d" * 40)])
        self.assertNotIn(self.DROPPED, fake.writes)

    def test_carried_ack_dropped_when_the_sensitive_lines_changed(self):
        code, fake, asked = self.run_carried(False)
        self.assertEqual((code, len(asked)), (1, 1))
        self.assertIn(self.DROPPED, fake.writes)
        patched = [b["body"] for m, p, b in fake.writes if m == "PATCH"] + \
                  [b["body"] for m, p, b in fake.writes if m == "POST" and p == "issues/7/comments"]
        self.assertIn("was removed", patched[0])

    def forged_comment(self, login="github-actions[bot]"):
        # What PR #3001's gate trusted: a digest of the current diff and the
        # current head, planted by any workflow running as the bot.
        fs = [sg.changed_file(f) for f in self.SENSITIVE]
        d = sg.sensitive_digest(fs, CONFIG, sg.review(fs)[0])
        body = (f"{sg.COMMENT_MARKER}\nforged\n<!-- security-gate:ack-digest={d} -->\n"
                f"<!-- security-gate:ack-head={'d' * 40} base=develop -->\n")
        return [{"id": 5, "body": body, "user": {"login": login}}]

    def test_forged_bot_markers_cannot_carry_an_ack(self):
        code, fake, asked = self.run_carried(False, comments=self.forged_comment())
        self.assertEqual(code, 1)
        self.assertEqual(asked, [("a" * 40, "b" * 40, "d" * 40)])  # decided from git, from the real acked head
        self.assertIn(self.DROPPED, fake.writes)

    def test_forged_bot_markers_without_a_push_log_drop_the_ack(self):
        code, fake, asked = self.run_carried(True, pushes=[], comments=self.forged_comment())
        self.assertEqual((code, asked), (1, []))
        self.assertIn(self.DROPPED, fake.writes)

    # The `/security-ack` comment command (security-ack-command.yml): the
    # workflow adds the label with its own token, so the label's `labeled`
    # event names the Actions bot. The acker is then the author of a
    # `/security-ack` comment shortly before it, under the same settle and
    # carry rules (the comment's time stands for the label's).

    BOT_LABEL = [{"event": "labeled", "label": {"name": "security-ack"}, "actor": {"login": "github-actions[bot]"},
                  "created_at": "2026-10-25T01:00:30Z"}]

    @staticmethod
    def cmd_comment(body="/security-ack", login="0xmanhnv", at="2026-10-25T01:00:00Z", updated=None, cid=1, kind="User"):
        return {"id": cid, "body": body, "user": {"login": login, "type": kind}, "created_at": at,
                "updated_at": updated or at}

    def carried_by_comment(self, comments, events=None, pushes=None, covers=True):
        return self.run_carried(covers, events=self.BOT_LABEL if events is None else events, comments=comments,
                                pushes=self.at_label("d" * 40) if pushes is None else pushes)

    def test_command_comment_by_an_acker_is_the_ack_record(self):
        code, fake, asked = self.carried_by_comment([self.cmd_comment()])
        self.assertEqual((code, asked), (0, []))
        self.assertNotIn(self.DROPPED, fake.writes)

    def test_command_ack_is_carried_with_the_same_rules_as_a_label_by_an_acker(self):
        # The comment's time picks the head: a... was the tip, d... was pushed later.
        log = [self.push("d" * 40, "2026-10-25T01:05:00Z"), self.push("a" * 40)]
        code, fake, asked = self.carried_by_comment([self.cmd_comment()], pushes=log, covers=True)
        self.assertEqual((code, asked[0][0]), (0, "a" * 40))
        code, fake, asked = self.carried_by_comment([self.cmd_comment()], pushes=log, covers=False)
        self.assertEqual(code, 1)
        self.assertIn(self.DROPPED, fake.writes)

    def test_command_ack_settles_like_a_label(self):
        log = [self.push("a" * 40, "2026-10-25T00:59:30Z"), self.push("c" * 40)]  # moved 30 s before the comment
        code, fake, asked = self.carried_by_comment([self.cmd_comment()], pushes=log)
        self.assertEqual((code, asked), (1, []))
        self.assertIn(self.DROPPED, fake.writes)

    def test_a_bot_label_without_an_acker_comment_does_not_count(self):
        cases = {
            "no comment": [],
            "a user who is not an acker": [self.cmd_comment(login="someone")],
            "an acker's comment is not the command": [self.cmd_comment(body="/security-ack please")],
            "the command is not on the first line": [self.cmd_comment(body="hi\n/security-ack")],
            "written by the bot itself": [self.cmd_comment(login="github-actions[bot]", kind="Bot")],
            "a bot account named like an acker": [self.cmd_comment(kind="Bot")],
            "posted after the label": [self.cmd_comment(at="2026-10-25T01:00:40Z")],
            "too long before the label": [self.cmd_comment(at="2026-10-25T00:40:00Z")],
            "edited later": [self.cmd_comment(updated="2026-10-25T01:00:20Z")],
            "withdrawn by /security-unack": [self.cmd_comment(), self.cmd_comment("/security-unack", at="2026-10-25T01:00:10Z", cid=2)],
        }
        for name, comments in cases.items():
            code, fake, asked = self.carried_by_comment(comments)
            self.assertEqual((code, asked), (1, []), name)  # blocked, like a label by a non-acker

    def test_unack_before_a_newer_ack_does_not_withdraw_it(self):
        comments = [self.cmd_comment(at="2026-10-25T00:59:00Z"),
                    self.cmd_comment("/security-unack", at="2026-10-25T00:59:30Z", cid=2),
                    self.cmd_comment(at="2026-10-25T01:00:00Z", cid=3)]
        self.assertEqual(self.carried_by_comment(comments)[0], 0)

    def test_a_label_by_someone_else_is_never_rescued_by_a_comment(self):
        events = [dict(self.BOT_LABEL[0], actor={"login": "someone"})]
        self.assertEqual(self.carried_by_comment([self.cmd_comment()], events=events)[0], 1)

    def test_retarget_after_the_command_comment_drops_it(self):
        events = self.BOT_LABEL + [{"event": "base_ref_changed", "created_at": "2026-10-25T01:00:45Z"}]
        code, fake, _ = self.carried_by_comment([self.cmd_comment()], events=events)
        self.assertEqual(code, 1)
        self.assertIn(self.DROPPED, fake.writes)

    def test_command_comments_are_never_trusted_without_the_label(self):
        pr = self.pr(labels=("security-sensitive",))
        routes = self.routes(pr, self.SENSITIVE, [])
        routes["issues/7/comments"] = [self.cmd_comment()]
        code, _ = self.run_gate("pull_request", {"pull_request": {"number": 7}}, routes)
        self.assertEqual(code, 1)

    def test_too_many_comments_fail_closed(self):
        with self.assertRaises(RuntimeError):
            self.carried_by_comment([self.cmd_comment(cid=i) for i in range(sg.MAX_EVENTS)])

    def test_acked_head_is_the_branch_tip_at_the_label(self):
        h, a, c = "d" * 40, "a" * 40, "c" * 40
        log = [self.push(h, "2026-10-25T01:05:00Z"),                  # after the label
               self.push(a, "2026-10-25T00:50:00Z"),                  # the tip at the label
               self.push(c, "2026-10-25T00:40:00Z", kind="branch_creation")]
        code, _, asked = self.run_carried(True, pushes=log)
        self.assertEqual((code, asked[0][0]), (0, a))
        # A force push counts like any other move of the branch.
        log[1] = self.push(a, "2026-10-25T00:50:00Z", kind="force_push")
        self.assertEqual(self.run_carried(True, pushes=log)[2][0][0], a)

    def test_push_log_without_an_answer_fails_closed(self):
        h, a = "d" * 40, "a" * 40
        cases = {
            "only pushes after the label": [self.push(h, "2026-10-25T01:05:00Z")],
            "moved moments before the label": [self.push(a, "2026-10-25T00:59:30Z"), self.push("c" * 40)],
            "pushed in the same second": [self.push(a, "2026-10-25T01:00:00Z"), self.push("c" * 40)],
            "deleted at the label": [self.push("0" * 40, kind="branch_deletion")],
            "not a commit id": [self.push("main")],
            "older entry listed first": [self.push("c" * 40, "2026-10-25T00:30:00Z"), self.push(a, "2026-10-25T00:59:50Z")],
            "another branch only": [self.push(a, ref="refs/heads/feature/y")],
        }
        for name, log in cases.items():
            code, fake, asked = self.run_carried(True, pushes=log)
            self.assertEqual((code, asked), (1, []), name)
            self.assertIn(self.DROPPED, fake.writes, name)

    def test_forged_commit_dates_and_runs_are_ignored(self):
        # The pusher writes author and committer dates, and any workflow can
        # create check suites or start runs. Planting them next to a push log
        # whose tip at the label is a...a changes nothing: only the log counts.
        pr = self.pr(labels=("security-sensitive", "security-ack"))
        pr["base"]["sha"] = "b" * 40
        routes = self.routes(pr, self.SENSITIVE, self.ACK_BY_OWNER,
                             pushes=[self.push("d" * 40, "2026-10-25T01:05:00Z"), self.push("a" * 40)])
        routes["pulls/7/commits"] = [{"sha": "d" * 40, "commit": {
            "author": {"date": "2026-10-25T00:30:00Z"}, "committer": {"date": "2026-10-25T00:30:00Z"}}}]
        routes["actions/runs"] = {"workflow_runs": [{"event": "pull_request", "head_sha": "d" * 40,
                                                     "created_at": "2026-10-25T01:00:02Z",
                                                     "path": ".github/workflows/security-gate.yml",
                                                     "actor": {"login": "0xmanhnv"}}]}
        routes["commits/" + "d" * 40 + "/check-suites"] = {"check_suites": [{"created_at": "2026-10-25T00:30:00Z"}]}
        asked = []

        def still_covers(gitdir, base_sha, acked, head_sha, config, env=None):
            asked.append(acked)
            return False
        with mock.patch.object(sg, "fetch_pr_commits", lambda *a: None), \
                mock.patch.object(sg, "ack_still_covers", still_covers):
            code, fake = self.run_gate("pull_request", self.SYNC, routes)
        self.assertEqual((code, asked), (1, ["a" * 40]))
        self.assertIn(self.DROPPED, fake.writes)

    def test_push_log_api_error_fails_closed(self):
        pr = self.pr(labels=("security-ack",))
        routes = self.routes(pr, self.SENSITIVE, self.ACK_BY_OWNER)
        del routes[self.ACTIVITY]  # the fake raises like an HTTP error
        code, fake = self.run_gate("pull_request", self.SYNC, routes)
        self.assertEqual(code, 1)
        self.assertIn(self.DROPPED, fake.writes)

    def test_fork_head_reads_the_forks_push_log(self):
        pr = self.pr(labels=("security-ack",), head_repo="fork/r")
        routes = self.routes(pr, self.SENSITIVE, self.ACK_BY_OWNER)
        routes["https://api.github.com/repos/fork/r/activity?ref=refs%2Fheads%2Ffeature%2Fx"] = routes.pop(self.ACTIVITY)
        code, fake = self.run_gate("pull_request", self.SYNC, routes)
        self.assertEqual((code, fake.writes), (0, []))

    def test_pr_touching_workflows_or_the_gate_gets_no_carried_ack(self):
        for name in (".github/workflows/api-ci.yml", ".github/actions/setup/action.yml",
                     ".github/security-paths.yml", ".github/scripts/security_gate.py"):
            files = self.SENSITIVE + [{"filename": name, "status": "modified", "deletions": 0, "patch": patch("x")}]
            code, fake, asked = self.run_carried(True, files=files)
            self.assertEqual((code, asked), (1, []), name)  # git is not even asked
            self.assertIn(self.DROPPED, fake.writes, name)
            # Acked on exactly this head, the same pull request passes.
            code, _, _ = self.run_carried(True, files=files, pushes=self.at_label("d" * 40))
            self.assertEqual(code, 0, name)

    def test_pr_touching_workflows_keeps_the_ack_over_clean_base_merges_only(self):
        files = self.SENSITIVE + [{"filename": ".github/workflows/api-ci.yml", "status": "modified",
                                   "deletions": 0, "patch": patch("x")}]
        code, fake, asked = self.run_carried(False, files=files, merges_only=True)
        self.assertEqual((code, asked), (0, []))  # the sensitive-digest path is not used
        self.assertNotIn(self.DROPPED, fake.writes)
        code, fake, _ = self.run_carried(True, files=files, merges_only=False)
        self.assertEqual(code, 1)
        self.assertIn(self.DROPPED, fake.writes)

    def test_touches_gate_sees_both_names_of_a_rename(self):
        moved = sg.ChangedFile("docs/x.yml", "renamed", 0, "", ".github/workflows/security-gate.yml")
        self.assertEqual(sg.touches_gate([moved]), ["docs/x.yml"])
        self.assertEqual(sg.touches_gate([sg.ChangedFile(".github/scripts/security_gate_test.py")]), [])

    def test_retargeted_after_the_ack_drops_it(self):
        events = self.ACK_BY_OWNER + [{"event": "base_ref_changed", "actor": {"login": "0xmanhnv"}}]
        code, fake, asked = self.run_carried(True, events=events, pushes=self.at_label("d" * 40))
        self.assertEqual((code, asked), (1, []))
        self.assertIn(self.DROPPED, fake.writes)
        # A retarget before the label does not matter.
        events = [{"event": "base_ref_changed", "actor": {"login": "0xmanhnv"}}] + self.ACK_BY_OWNER
        self.assertEqual(self.run_carried(True, events=events, pushes=self.at_label("d" * 40))[0], 0)

    RULESET = [{"type": "workflows", "parameters": {"workflows": [
        {"path": ".github/workflows/security-gate.yml", "ref": "refs/heads/develop", "repository_id": 1}]}}]
    GATE_EDIT = [{"filename": ".github/workflows/security-gate.yml", "status": "modified", "deletions": 1,
                  "patch": patch("x")}]

    def test_gate_editing_pr_needs_the_ack_on_its_exact_head(self):
        # Its own workflows run on its events, but they cannot rewrite the
        # push log: the tip at the label decides, also with a ruleset.
        h = "d" * 40
        code, fake, asked = self.run_carried(True, files=self.GATE_EDIT, rules=self.RULESET)
        self.assertEqual((code, asked), (1, []))  # acked a...a, head d...d: no carry, git not asked
        self.assertIn(self.DROPPED, fake.writes)
        code, fake, _ = self.run_carried(False, files=self.GATE_EDIT, pushes=self.at_label(h), rules=self.RULESET)
        self.assertEqual(code, 0)
        self.assertNotIn(self.DROPPED, fake.writes)
        body = [b["body"] for m, p, b in fake.writes if m == "POST" and p == "issues/7/comments"][0]
        self.assertNotIn("no ruleset requires", body)

    def test_gate_editing_pr_in_the_merge_queue(self):
        event = {"merge_group": {"head_ref": "refs/heads/gh-readonly-queue/develop/pr-7-abc123"}}
        code, fake, _ = self.run_carried(True, files=self.GATE_EDIT, rules=self.RULESET,
                                         event_name="merge_group", event=event)
        self.assertEqual((code, fake.writes), (1, []))
        code, fake, _ = self.run_carried(True, files=self.GATE_EDIT, rules=self.RULESET, pushes=self.at_label("d" * 40),
                                         event_name="merge_group", event=event)
        self.assertEqual((code, fake.writes), (0, []))

    def test_gate_editing_pr_without_a_ruleset_is_flagged(self):
        code, fake, _ = self.run_carried(True, files=self.GATE_EDIT, pushes=self.at_label("d" * 40))
        self.assertEqual(code, 0)
        body = [b["body"] for m, p, b in fake.writes if m == "POST" and p == "issues/7/comments"][0]
        self.assertIn("no ruleset requires the gate workflow", body)
        code, fake, _ = self.run_carried(True, pushes=self.at_label("d" * 40))  # not gate-touching: no flag
        body = [b["body"] for m, p, b in fake.writes if m == "POST" and p == "issues/7/comments"][0]
        self.assertNotIn("no ruleset requires", body)

    def test_comment_shows_the_acknowledged_commit(self):
        code, fake, _ = self.run_carried(True)
        body = [b["body"] for m, p, b in fake.writes if m == "POST" and p == "issues/7/comments"][0]
        self.assertIn(f"Acknowledged commit: `{'a' * 40}` (head now `{'d' * 40}`)", body)

    def test_event_list_that_does_not_end_with_the_label_is_not_trusted(self):
        # The label is on the PR, so the newest security-ack event must be `labeled`.
        events = self.ACK_BY_OWNER + [{"event": "unlabeled", "label": {"name": "security-ack"},
                                       "actor": {"login": "0xmanhnv"}}]
        self.assertEqual(self.run_carried(True, events=events, pushes=self.at_label("d" * 40))[0], 1)

    def test_too_many_events_fails_closed(self):
        events = [{"event": "commented"}] * sg.MAX_EVENTS + self.ACK_BY_OWNER
        with self.assertRaises(RuntimeError):
            self.run_carried(True, events=events, pushes=self.at_label("d" * 40))

    def test_merge_group_with_an_uncovered_ack_blocks_without_writing(self):
        event = {"merge_group": {"head_ref": "refs/heads/gh-readonly-queue/develop/pr-7-abc123"}}
        code, fake, _ = self.run_carried(False, event_name="merge_group", event=event)
        self.assertEqual((code, fake.writes), (1, []))
        code, fake, _ = self.run_carried(False, event_name="merge_group", event=event, pushes=self.at_label("d" * 40))
        self.assertEqual((code, fake.writes), (0, []))

    def test_fork_pr_is_read_only(self):
        code, fake = self.run_gate("pull_request", {"pull_request": {"number": 7}},
                                   self.routes(self.pr(head_repo="fork/r"), self.SENSITIVE))
        self.assertEqual(code, 1)
        self.assertEqual(fake.writes, [])

    def test_merge_group_reads_labels_and_never_writes(self):
        event = {"merge_group": {"head_ref": "refs/heads/gh-readonly-queue/develop/pr-7-abc123"}}
        routes = self.routes(self.pr(labels=("security-ack",)), self.SENSITIVE, self.ACK_BY_OWNER)
        code, fake = self.run_gate("merge_group", event, routes)
        self.assertEqual((code, fake.writes), (0, []))
        routes = self.routes(self.pr(), self.SENSITIVE)
        code, fake = self.run_gate("merge_group", event, routes)
        self.assertEqual((code, fake.writes), (1, []))

    def test_merge_group_ignores_stale_alerts_on_the_pr_merge_ref(self):
        """The PR merge ref keeps an old analysis; the group's own ref decides."""
        ref = "refs/heads/gh-readonly-queue/develop/pr-7-abc123"
        event = {"merge_group": {"head_ref": ref}}
        routes = self.routes(self.pr(labels=("security-ack",)), self.SENSITIVE, self.ACK_BY_OWNER)
        routes["code-scanning/alerts?ref=refs/pull/7/merge"] = [{"number": 9, "rule": {"security_severity_level": "high"}}]
        routes["code-scanning/alerts?ref=" + ref] = [{"number": 1, "rule": {"security_severity_level": "low"}}]
        routes["code-scanning/alerts?ref=refs/heads/develop"] = []
        self.assertEqual(self.run_gate("merge_group", event, routes)[0], 0)
        routes["code-scanning/alerts?ref=" + ref] = [{"number": 9, "rule": {"security_severity_level": "high"}}]
        self.assertEqual(self.run_gate("merge_group", event, routes)[0], 1)

    def test_release_pr_evaluates_only_what_it_adds_to_develop(self):
        pr = self.pr(base="main", head_ref="release/v1.2.3")
        routes = self.routes(pr, self.SENSITIVE)  # the full diff carries develop's sensitive change
        routes["compare/develop..." + "d" * 40] = {"files": [{"filename": "versions.yaml", "status": "modified",
                                                             "deletions": 1, "patch": patch("v: 1.2.3")}]}
        code, _ = self.run_gate("pull_request", {"pull_request": {"number": 7}}, routes)
        self.assertEqual(code, 0)
        routes["compare/develop..." + "d" * 40] = {"files": self.SENSITIVE}
        code, _ = self.run_gate("pull_request", {"pull_request": {"number": 7}}, routes)
        self.assertEqual(code, 1)

    def test_release_pr_without_integration_branch_uses_its_own_diff(self):
        pr = self.pr(base="main", head_ref="release/v1.2.3")
        with mock.patch.dict(os.environ, {"INTEGRATION_BRANCH": ""}):
            self.assertIsNone(sg.release_files(None, pr))

    def test_api_error_fails_closed(self):
        routes = self.routes(self.pr(), self.SENSITIVE)
        del routes["pulls/7/files"]
        with self.assertRaises(RuntimeError):
            self.run_gate("pull_request", {"pull_request": {"number": 7}}, routes)


class PushLogTest(unittest.TestCase):
    """acked_head walks every page of the push log and orders it itself."""

    class Pages:
        def __init__(self, pages):
            self.pages, self.api, self.urls = pages, "https://api.github.com", []

        def request(self, method, url):
            self.urls.append(url)
            i = len(self.urls) - 1
            more = f'<https://api.github.com/next?page={i + 1}>; rel="next"' if i + 1 < len(self.pages) else ""
            return self.pages[i], more

    PR = {"head": {"ref": "feature/x", "repo": {"full_name": "o/r"}, "sha": "d" * 40}}
    ACK = {"created_at": "2026-10-25T01:00:00Z"}

    def test_reads_every_page_and_sorts_by_time(self):
        push = GateTest.push
        pages = [[push("e" * 40, "2026-10-25T00:10:00Z")],          # ascending, across two pages
                 [push("a" * 40, "2026-10-25T00:50:00Z"), push("d" * 40, "2026-10-25T01:20:00Z")]]
        gh = self.Pages(pages)
        self.assertEqual(sg.acked_head(gh, self.PR, self.ACK), "a" * 40)
        self.assertEqual(len(gh.urls), 2)
        self.assertIn("/repos/o/r/activity?ref=refs%2Fheads%2Ffeature%2Fx", gh.urls[0])

    def test_same_second_pushes_are_ordered_by_id(self):
        one, two = GateTest.push("a" * 40), GateTest.push("e" * 40)
        one["id"], two["id"] = 2, 1
        self.assertEqual(sg.acked_head(self.Pages([[two, one]]), self.PR, self.ACK), "a" * 40)

    def test_a_log_longer_than_the_page_cap_fails_closed(self):
        pages = [[GateTest.push("a" * 40)]] * (sg.MAX_ACTIVITY_PAGES + 1)
        self.assertIsNone(sg.acked_head(self.Pages(pages), self.PR, self.ACK))

    def test_missing_label_time_or_head_repo_fails_closed(self):
        gh = self.Pages([[GateTest.push("a" * 40)]])
        self.assertIsNone(sg.acked_head(gh, self.PR, {}))
        self.assertIsNone(sg.acked_head(gh, {"head": {"ref": "feature/x", "repo": None}}, self.ACK))


class RerunTest(unittest.TestCase):
    """The label workflow's `rerun` command: it only asks the gate to run again."""

    LABELED = {"action": "labeled", "label": {"name": "security-ack"},
               "pull_request": {"number": 7, "head": {"repo": {"full_name": "o/r"}}}}

    @staticmethod
    def run_(run_id, started, status="completed", head="d" * 40, path=".github/workflows/security-gate.yml",
             repo="o/r", created=None):
        return {"id": run_id, "event": "pull_request", "head_sha": head, "path": path, "status": status,
                "created_at": created or started, "run_started_at": started,
                "head_repository": {"full_name": repo}}

    def rerun(self, runs_seq, event=None, state="open"):
        """runs_seq: the gate runs listed on each poll (the last one repeats)."""
        polls = []
        routes = {"actions/runs/99": {"created_at": "2026-10-25T01:00:05Z"},
                  "pulls/7": {"state": state, "head": {"sha": "d" * 40}}}
        fake = FakeGitHub(routes)

        def request(self_, method, path, body=None, ok404=False):
            if method == "GET" and path.startswith("actions/runs?"):
                polls.append(path)
                runs = runs_seq[min(len(polls), len(runs_seq)) - 1]
                return {"workflow_runs": runs}, ""
            return fake.request(method, path, body, ok404)
        clock = [datetime.datetime(2026, 10, 25, 1, 0, 6, tzinfo=datetime.timezone.utc)]

        def sleep(sec):
            clock[0] += datetime.timedelta(seconds=sec)
        with tempfile.TemporaryDirectory() as d:
            ev = pathlib.Path(d, "event.json")
            ev.write_text(json.dumps(event or self.LABELED))
            env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "t", "GITHUB_EVENT_NAME": "pull_request",
                   "GITHUB_EVENT_PATH": str(ev), "GITHUB_RUN_ID": "99"}
            with mock.patch.dict(os.environ, env), mock.patch.object(sg.GitHub, "request", request), \
                    mock.patch("builtins.print"):
                code = sg.cmd_rerun(sleep=sleep, now=lambda: clock[0])
        return code, [w for w in fake.writes], polls

    def test_reruns_the_finished_gate_run_of_the_head(self):
        old = self.run_(1, "2026-10-25T00:40:00Z")
        newest = self.run_(2, "2026-10-25T00:55:00Z")
        decoys = [self.run_(5, "2026-10-25T00:58:00Z", path=".github/workflows/other.yml"),
                  self.run_(6, "2026-10-25T00:58:00Z", head="a" * 40),
                  self.run_(7, "2026-10-25T00:58:00Z", repo="fork/r")]
        code, writes, _ = self.rerun([[old, newest] + decoys])
        self.assertEqual((code, writes), (0, [("POST", "actions/runs/2/rerun", None)]))

    def test_waits_for_a_running_gate_run_then_reruns_it(self):
        running = self.run_(2, "2026-10-25T00:59:00Z", status="in_progress")
        done = self.run_(2, "2026-10-25T00:59:00Z")
        code, writes, polls = self.rerun([[running], [running], [done]])
        self.assertEqual((code, writes, len(polls)), (0, [("POST", "actions/runs/2/rerun", None)], 3))

    def test_a_run_started_after_the_change_already_read_the_label(self):
        code, writes, _ = self.rerun([[self.run_(2, "2026-10-25T01:00:30Z", status="in_progress")]])
        self.assertEqual((code, writes), (0, []))
        # A re-run attempt started after the change counts too (run_started_at is per attempt).
        code, writes, _ = self.rerun([[self.run_(2, "2026-10-25T01:00:30Z", created="2026-10-25T00:30:00Z")]])
        self.assertEqual((code, writes), (0, []))

    def test_no_gate_run_within_the_wait_fails_visibly(self):
        code, writes, polls = self.rerun([[]])
        self.assertEqual((code, writes), (1, []))
        self.assertGreater(len(polls), 1)

    def test_ignores_other_events_forks_and_closed_prs(self):
        cases = [dict(self.LABELED, label={"name": "run-e2e"}),
                 dict(self.LABELED, action="edited", changes={"title": {"from": "x"}}),
                 dict(self.LABELED, action="synchronize"),
                 dict(self.LABELED, pull_request={"number": 7, "head": {"repo": {"full_name": "fork/r"}}})]
        for ev in cases:
            code, writes, polls = self.rerun([[self.run_(2, "2026-10-25T00:55:00Z")]], event=ev)
            self.assertEqual((code, writes, polls), (0, [], []), ev)
        code, writes, _ = self.rerun([[self.run_(2, "2026-10-25T00:55:00Z")]], state="closed")
        self.assertEqual((code, writes), (0, []))

    def test_unlabel_and_retarget_rerun_too(self):
        for ev in (dict(self.LABELED, action="unlabeled"),
                   dict(self.LABELED, action="edited", changes={"base": {"ref": {"from": "feature/p"}}})):
            code, writes, _ = self.rerun([[self.run_(2, "2026-10-25T00:55:00Z")]], event=ev)
            self.assertEqual((code, writes), (0, [("POST", "actions/runs/2/rerun", None)]), ev)


class AckCommandTest(unittest.TestCase):
    """`ackcmd`: /security-ack and /security-unack from an acker."""

    def event(self, body="/security-ack", pr=True, action="created"):
        issue = {"number": 7}
        if pr:
            issue["pull_request"] = {"url": "x"}
        return {"action": action, "issue": issue, "comment": {"id": 11, "body": body}}

    def run_cmd(self, event, live=None, state="open", event_name="issue_comment"):
        live = live if live is not None else GateTest.cmd_comment(event["comment"]["body"], cid=11)
        routes = {"issues/comments/11": live, "pulls/7": {"state": state}}
        fake = FakeGitHub(routes)
        with tempfile.TemporaryDirectory() as d:
            ev, out = pathlib.Path(d, "event.json"), pathlib.Path(d, "out")
            ev.write_text(json.dumps(event))
            env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "t", "GITHUB_EVENT_NAME": event_name,
                   "GITHUB_EVENT_PATH": str(ev), "GITHUB_OUTPUT": str(out),
                   "SECURITY_PATHS": str(ROOT / ".github/security-paths.yml")}
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(sg.GitHub, "request", lambda self, *a, **k: fake.request(*a, **k)), \
                    mock.patch("builtins.print"):
                code = sg.cmd_ackcmd()
            acted = out.exists() and "acted=true" in out.read_text()
        return code, fake.writes, acted

    LABEL = ("POST", "issues/7/labels", {"labels": ["security-ack"]})
    UNLABEL = ("DELETE", "issues/7/labels/security-ack", None)

    def test_an_acker_adds_the_label_and_gets_a_thumbs_up(self):
        code, writes, acted = self.run_cmd(self.event())
        self.assertEqual((code, acted), (0, True))
        self.assertEqual(writes, [self.LABEL, ("POST", "issues/comments/11/reactions", {"content": "+1"})])

    def test_unack_removes_the_label_with_a_thumbs_down(self):
        code, writes, acted = self.run_cmd(self.event("/security-unack"))
        self.assertEqual((code, acted), (0, True))
        self.assertEqual(writes, [self.UNLABEL, ("POST", "issues/comments/11/reactions", {"content": "-1"})])

    def test_everything_else_is_ignored_without_a_write(self):
        live = GateTest.cmd_comment
        cases = {
            "not a pull request": (self.event(pr=False), None),
            "not a command": (self.event("looks good"), None),
            "a longer first line": (self.event("/security-ack now"), None),
            "an edited comment": (self.event(), live(updated="2026-10-25T01:00:20Z", cid=11)),
            "edited into another command": (self.event(), live("/security-unack", cid=11)),
            "not an acker": (self.event(), live(login="someone", cid=11)),
            "a bot named like an acker": (self.event(), live(kind="Bot", cid=11)),
            "an edit event": (self.event(action="edited"), None),
        }
        for name, (ev, comment) in cases.items():
            code, writes, acted = self.run_cmd(ev, live=comment)
            self.assertEqual((code, writes, acted), (0, [], False), name)

    def test_other_events_and_closed_pull_requests_do_nothing(self):
        self.assertEqual(self.run_cmd(self.event(), event_name="pull_request"), (0, [], False))
        self.assertEqual(self.run_cmd(self.event(), state="closed"), (0, [], False))

    def test_the_command_reads_the_acker_from_the_repo_list_not_the_event(self):
        # The commenter named in the event payload plays no part: the live
        # comment's author decides.
        ev = self.event()
        ev["comment"]["user"] = {"login": "0xmanhnv"}
        code, writes, acted = self.run_cmd(ev, live=GateTest.cmd_comment(login="someone", cid=11))
        self.assertEqual((writes, acted), ([], False))


class RerunAfterCommandTest(unittest.TestCase):
    """The rerun job after a command: the bot's label event starts no workflow."""

    EVENT = {"action": "created", "issue": {"number": 7, "pull_request": {"url": "x"}},
             "comment": {"id": 11, "body": "/security-ack"}}

    def rerun(self, event=None, head_repo="o/r", runs=None):
        runs = runs if runs is not None else [RerunTest.run_(2, "2026-10-25T00:55:00Z")]
        routes = {"actions/runs/99/jobs": {"jobs": [
                      {"status": "completed", "started_at": "2026-10-25T01:00:00Z"},
                      {"status": "in_progress", "started_at": "2026-10-25T01:00:40Z"}]},
                  "pulls/7": {"state": "open", "head": {"sha": "d" * 40, "repo": {"full_name": head_repo}}}}
        fake = FakeGitHub(routes)

        def request(self_, method, path, body=None, ok404=False):
            if method == "GET" and path.startswith("actions/runs?"):
                return {"workflow_runs": runs}, ""
            return fake.request(method, path, body, ok404)
        clock = [datetime.datetime(2026, 10, 25, 1, 1, 0, tzinfo=datetime.timezone.utc)]
        with tempfile.TemporaryDirectory() as d:
            ev = pathlib.Path(d, "event.json")
            ev.write_text(json.dumps(event or self.EVENT))
            env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "t", "GITHUB_EVENT_NAME": "issue_comment",
                   "GITHUB_EVENT_PATH": str(ev), "GITHUB_RUN_ID": "99"}
            with mock.patch.dict(os.environ, env), mock.patch.object(sg.GitHub, "request", request), \
                    mock.patch("builtins.print"):
                code = sg.cmd_rerun(sleep=lambda s: clock.__setitem__(0, clock[0] + datetime.timedelta(seconds=s)),
                                    now=lambda: clock[0])
        return code, fake.writes

    def test_reruns_the_heads_gate_run(self):
        self.assertEqual(self.rerun(), (0, [("POST", "actions/runs/2/rerun", None)]))

    def test_a_run_that_started_after_the_label_changed_is_left_alone(self):
        # Compared with this job's own start, not the workflow run's creation.
        run = RerunTest.run_(2, "2026-10-25T01:00:50Z")
        self.assertEqual(self.rerun(runs=[run]), (0, []))
        run = RerunTest.run_(2, "2026-10-25T01:00:10Z")  # before the job: it read the label too early
        self.assertEqual(self.rerun(runs=[run]), (0, [("POST", "actions/runs/2/rerun", None)]))

    def test_other_comments_and_fork_pull_requests_do_nothing(self):
        for ev in (dict(self.EVENT, comment={"id": 11, "body": "thanks"}),
                   dict(self.EVENT, issue={"number": 7}),
                   dict(self.EVENT, action="edited")):
            self.assertEqual(self.rerun(event=ev), (0, []), ev)
        self.assertEqual(self.rerun(head_repo="fork/r"), (0, []))


class LargePullRequestTest(unittest.TestCase):
    """A pull request of 3000+ files: the API list is cut off, so the gate
    diffs the two commits with git (never checking either out)."""

    def git(self, d, *args):
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        return subprocess.run(["git", "-C", d, *args], check=True, capture_output=True, text=True, env=env).stdout.strip()

    def make_repo(self, d, sensitive_line="x := 1"):
        """main has an old file and a to-be-removed one; the head adds many
        plain files, a sensitive file, a TLS-off line, a binary and a weird name."""
        self.git(d, "init", "-q", "-b", "main")
        for name, body in (("server/pkg/httpsec/ssrf.go", "package httpsec\n"), ("docs/old.md", "old\n"),
                           ("web/src/a.tsx", "a\n")):
            pathlib.Path(d, name).parent.mkdir(parents=True, exist_ok=True)
            pathlib.Path(d, name).write_text(body)
        self.git(d, "add", "."); self.git(d, "commit", "-qm", "base")
        self.git(d, "rev-parse", "HEAD")
        self.git(d, "checkout", "-q", "-b", "feature")
        pathlib.Path(d, "server/pkg/httpsec/ssrf.go").write_text(f"package httpsec\n{sensitive_line}\n")
        pathlib.Path(d, "server/pkg/x.go").write_text("package pkg\nvar c = &tls.Config{InsecureSkipVerify: true}\n")
        pathlib.Path(d, "docs/old.md").unlink()
        pathlib.Path(d, "bin.dat").write_bytes(b"\0\1\2")
        pathlib.Path(d, "docs/with space.md").write_text("hi\n")
        pathlib.Path(d, "docs/gen").mkdir()
        for i in range(60):
            pathlib.Path(d, f"docs/gen/{i}.md").write_text("x\n")
        self.git(d, "add", "."); self.git(d, "commit", "-qm", "head")
        # main moves on after the branch point: the three-dot diff must ignore it
        self.git(d, "checkout", "-q", "main")
        pathlib.Path(d, "other.txt").write_text("later\n")
        self.git(d, "add", "."); self.git(d, "commit", "-qm", "main moves")
        return self.git(d, "rev-parse", "main"), self.git(d, "rev-parse", "feature")

    def test_git_file_list_matches_the_api_shape(self):
        with tempfile.TemporaryDirectory() as d:
            base, head = self.make_repo(d)
            files = {f.filename: f for f in sg.git_changed_files(d, base, head, CONFIG)}
        self.assertNotIn("other.txt", files)  # merge-base diff, like GitHub's
        self.assertEqual(files["docs/old.md"].status, "removed")
        self.assertEqual(files["docs/old.md"].deletions, 1)
        self.assertEqual(files["docs/with space.md"].status, "added")
        self.assertEqual(files["docs/gen/7.md"].patch, "")  # no rule or path category reads it
        self.assertIsNone(files["bin.dat"].patch)
        self.assertTrue(files["server/pkg/httpsec/ssrf.go"].patch.startswith("@@"))
        findings, unreviewed = sg.review(list(files.values()))
        self.assertEqual([f.rule for f in findings if f.severity == "HIGH"], ["GO-TLS-NOVERIFY"])
        self.assertIn("bin.dat", unreviewed)
        self.assertIn("server/pkg/httpsec/ssrf.go", sg.classify(list(files.values()), CONFIG)["outbound-ssrf"])

    def test_digest_follows_the_sensitive_lines_only(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as e:
            base, head = self.make_repo(d)
            one = sg.git_changed_files(d, base, head, CONFIG)
            again = sg.git_changed_files(d, base, head, CONFIG)
            base2, head2 = self.make_repo(e, sensitive_line="x := 2")
            two = sg.git_changed_files(e, base2, head2, CONFIG)
        digest = lambda fs: sg.sensitive_digest(fs, CONFIG, sg.review(fs)[0])
        self.assertEqual(digest(one), digest(again))
        self.assertNotEqual(digest(one), digest(two))

    def run_large(self, labels=(), events=()):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as ev_dir:
            base, head = self.make_repo(d)
            pr = {"number": 7, "changed_files": 3000, "labels": [{"name": n} for n in labels],
                  "head": {"sha": head, "ref": "feature/x", "repo": {"full_name": "o/r"}},
                  "base": {"ref": "main", "sha": base}}
            routes = {"pulls/7": pr, "issues/7/events": list(events), "issues/7/comments": [],
                      "commits/" + head + "/check-runs": {"check_runs": []},  # no pulls/7/files route: the API list is not used
                      GateTest.ACTIVITY: [GateTest.push(head)]}
            fake = FakeGitHub(routes)
            evp = pathlib.Path(ev_dir, "event.json")
            evp.write_text(json.dumps({"pull_request": {"number": 7}}))
            env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_TOKEN": "t", "GITHUB_EVENT_NAME": "pull_request",
                   "GITHUB_EVENT_PATH": str(evp), "SECURITY_PATHS": str(ROOT / ".github/security-paths.yml"),
                   "GATE_DIR": d, "INTEGRATION_BRANCH": ""}
            fetched = []
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(sg.GitHub, "request", lambda self, *a, **k: fake.request(*a, **k)), \
                    mock.patch.object(sg, "fetch_pr_commits", lambda *a: fetched.append(a)), \
                    mock.patch("builtins.print"):
                code = sg.cmd_gate()
        return code, fake, fetched

    def test_gate_uses_git_for_3000_files_and_blocks_without_ack(self):
        code, fake, fetched = self.run_large()
        self.assertEqual(code, 1)
        self.assertEqual(len(fetched), 1)  # fetched the PR's two commits, nothing else
        self.assertTrue(any(w[0] == "POST" and w[2] == {"labels": ["security-sensitive"]} for w in fake.writes))

    def test_gate_still_blocks_a_high_finding_with_ack(self):
        code, _, _ = self.run_large(labels=["security-ack"], events=GateTest.ACK_BY_OWNER)
        self.assertEqual(code, 1)  # GO-TLS-NOVERIFY is HIGH whatever the ack says

    def test_fetch_requires_a_git_checkout(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(RuntimeError):
                sg.fetch_pr_commits(d, "o/r", "https://github.com", "t", "a" * 40, "b" * 40)

    def test_fewer_than_3000_files_still_use_the_api(self):
        routes = GateTest.routes(GateTest(), GateTest.pr(GateTest()), GateTest.PLAIN)
        code, _ = GateTest.run_gate(GateTest(), "pull_request", {"pull_request": {"number": 7}}, routes)
        self.assertEqual(code, 0)


class CoveredByMergesTest(unittest.TestCase):
    """covered_by_merges on a real repository: a head that only merged the
    base branch in (and renumbered its migration) keeps the ack; any other
    change to a sensitive file does not."""

    git = LargePullRequestTest.git
    SENSITIVE = "server/pkg/httpsec/ssrf.go"
    NAMES = {"server/pkg/httpsec/ssrf.go", "server/migrations/000011_finding_x.up.sql"}

    def write(self, d, name, body):
        pathlib.Path(d, name).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(d, name).write_text(body)

    def commit(self, d, msg):
        self.git(d, "add", "-A"); self.git(d, "commit", "-qm", msg)
        return self.git(d, "rev-parse", "HEAD")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.d = self.tmp.name
        self.git(d, "init", "-q", "-b", "develop")
        lines = [f"line {i}" for i in range(40)]
        self.write(d, self.SENSITIVE, "\n".join(lines) + "\n")
        self.write(d, "server/migrations/000009_base.up.sql", "SELECT 9;\n")
        self.write(d, "web/a.tsx", "a\n")
        self.commit(d, "base")
        self.git(d, "checkout", "-q", "-b", "feature")
        lines[2] = "line 2 changed by the PR"
        self.write(d, self.SENSITIVE, "\n".join(lines) + "\n")
        self.write(d, "server/migrations/000010_finding_x.up.sql", "GRANT SELECT ON f TO app;\n")
        self.acked = self.commit(d, "pr")
        # develop moves on: another line of the same sensitive file, and a
        # migration that takes the PR's number.
        self.git(d, "checkout", "-q", "develop")
        dev = self.SENSITIVE
        text = pathlib.Path(d, dev).read_text().replace("line 30", "line 30 changed on develop")
        self.write(d, dev, text)
        self.write(d, "server/migrations/000010_other.up.sql", "SELECT 10;\n")
        self.base = self.commit(d, "develop moves")
        self.git(d, "checkout", "-q", "feature")

    def tearDown(self):
        self.tmp.cleanup()

    def merge_and_renumber(self):
        self.git(self.d, "merge", "-q", "--no-edit", "develop")
        self.git(self.d, "mv", "server/migrations/000010_finding_x.up.sql", "server/migrations/000011_finding_x.up.sql")
        return self.commit(self.d, "renumber 10 -> 11")

    def covered(self, head):
        return sg.covered_by_merges(self.d, self.acked, self.base, head, self.NAMES)

    def test_clean_base_merge_and_renumber_keep_the_ack(self):
        self.assertTrue(self.covered(self.merge_and_renumber()))

    def test_plain_file_commit_after_the_merge_keeps_the_ack(self):
        self.merge_and_renumber()
        self.write(self.d, "web/a.tsx", "b\n")
        self.assertTrue(self.covered(self.commit(self.d, "web only")))

    def test_sensitive_commit_after_the_merge_drops_it(self):
        self.merge_and_renumber()
        text = pathlib.Path(self.d, self.SENSITIVE).read_text().replace("line 5", "line 5 sneaked in")
        self.write(self.d, self.SENSITIVE, text)
        self.assertFalse(self.covered(self.commit(self.d, "sensitive")))

    def test_change_hidden_in_the_merge_commit_drops_it(self):
        self.git(self.d, "merge", "-q", "--no-commit", "develop")
        text = pathlib.Path(self.d, self.SENSITIVE).read_text().replace("line 7", "line 7 in the merge")
        self.write(self.d, self.SENSITIVE, text)
        self.git(self.d, "mv", "server/migrations/000010_finding_x.up.sql", "server/migrations/000011_finding_x.up.sql")
        self.assertFalse(self.covered(self.commit(self.d, "evil merge")))

    def test_renumber_that_also_edits_the_migration_drops_it(self):
        self.merge_and_renumber()
        self.write(self.d, "server/migrations/000011_finding_x.up.sql", "GRANT ALL ON f TO app;\n")
        self.assertFalse(self.covered(self.commit(self.d, "edit")))

    def test_rebase_drops_it(self):
        self.git(self.d, "rebase", "-q", "develop")
        self.git(self.d, "mv", "server/migrations/000010_finding_x.up.sql", "server/migrations/000011_finding_x.up.sql")
        self.assertFalse(self.covered(self.commit(self.d, "renumber after rebase")))

    def still_covers(self, head):
        return sg.ack_still_covers(self.d, self.base, self.acked, head, CONFIG)

    def test_digests_are_recomputed_from_git(self):
        self.assertTrue(self.still_covers(self.acked))
        self.assertTrue(self.still_covers(self.merge_and_renumber()))
        self.write(self.d, "web/a.tsx", "b\n")
        self.assertTrue(self.still_covers(self.commit(self.d, "web only")))
        text = pathlib.Path(self.d, self.SENSITIVE).read_text().replace("line 5", "line 5 changed")
        self.write(self.d, self.SENSITIVE, text)
        self.assertFalse(self.still_covers(self.commit(self.d, "sensitive")))

    def test_rebase_with_the_same_sensitive_lines_keeps_it(self):
        self.git(self.d, "rebase", "-q", "develop")
        self.git(self.d, "mv", "server/migrations/000010_finding_x.up.sql", "server/migrations/000011_finding_x.up.sql")
        self.assertTrue(self.still_covers(self.commit(self.d, "renumber after rebase")))

    def test_renaming_a_sensitive_file_needs_a_new_ack(self):
        self.git(self.d, "mv", self.SENSITIVE, "server/pkg/httpsec/ssrf_guard.go")
        self.assertFalse(self.still_covers(self.commit(self.d, "rename")))

    def test_unknown_acked_commit_does_not_cover(self):
        self.assertFalse(sg.ack_still_covers(self.d, self.base, "f" * 40, self.acked, CONFIG))

    def test_unknown_acked_commit_counts_as_not_covered(self):
        self.assertFalse(sg.covered_by_merges(self.d, "f" * 40, self.base, self.merge_and_renumber(), self.NAMES))


class OnlyBaseMergesTest(unittest.TestCase):
    """only_base_merges on a real repository: a pull request that changes a
    workflow keeps its ack only while its head is exactly the acknowledged
    commit plus clean merges of the base branch."""

    git = LargePullRequestTest.git
    write = CoveredByMergesTest.write
    commit = CoveredByMergesTest.commit
    WORKFLOW = ".github/workflows/api-ci.yml"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.d = self.tmp.name
        self.git(d, "init", "-q", "-b", "develop")
        self.write(d, self.WORKFLOW, "name: API CI\non: pull_request\n")
        self.write(d, "server/x.go", "package x\n")
        self.commit(d, "base")
        self.git(d, "checkout", "-q", "-b", "feature")
        self.write(d, self.WORKFLOW, "name: API CI\non: pull_request\nenv: {A: 1}\n")
        self.acked = self.commit(d, "pr edits the workflow")
        self.git(d, "checkout", "-q", "develop")
        self.write(d, "server/y.go", "package x // develop\n")
        self.base = self.commit(d, "develop moves")
        self.git(d, "checkout", "-q", "feature")

    def tearDown(self):
        self.tmp.cleanup()

    def ok(self, head):
        return sg.only_base_merges(self.d, self.acked, self.base, head)

    def test_the_acked_head_itself(self):
        self.assertTrue(self.ok(self.acked))

    def test_clean_merge_of_the_base_keeps_it(self):
        self.git(self.d, "merge", "-q", "--no-edit", "develop")
        self.assertTrue(self.ok(self.git(self.d, "rev-parse", "HEAD")))

    def test_workflow_edit_hidden_in_the_merge_drops_it(self):
        self.git(self.d, "merge", "-q", "--no-commit", "develop")
        self.write(self.d, self.WORKFLOW, "name: API CI\non: pull_request\nenv: {A: 2}\n")
        self.assertFalse(self.ok(self.commit(self.d, "evil merge")))

    def test_any_commit_after_the_merge_drops_it(self):
        self.git(self.d, "merge", "-q", "--no-edit", "develop")
        self.write(self.d, "server/x.go", "package x // later\n")
        self.assertFalse(self.ok(self.commit(self.d, "non-workflow change")))

    def test_conflict_resolved_by_hand_drops_it(self):
        self.git(self.d, "checkout", "-q", "develop")
        self.write(self.d, self.WORKFLOW, "name: API CI\non: pull_request\nenv: {B: 1}\n")
        self.base = self.commit(self.d, "develop edits the same line")
        self.git(self.d, "checkout", "-q", "feature")
        subprocess.run(["git", "-C", self.d, "merge", "-q", "--no-edit", "develop"], capture_output=True)
        self.write(self.d, self.WORKFLOW, "name: API CI\non: pull_request\nenv: {A: 1, B: 1}\n")
        self.assertFalse(self.ok(self.commit(self.d, "resolved")))

    def test_rebase_drops_it(self):
        self.git(self.d, "rebase", "-q", "develop")
        self.assertFalse(self.ok(self.git(self.d, "rev-parse", "HEAD")))

    def test_unknown_acked_commit_does_not_cover(self):
        self.assertFalse(sg.only_base_merges(self.d, "f" * 40, self.base, self.acked))


class SyncCountedTest(unittest.TestCase):
    """sync_counted on a real repository: a pull request that merges develop
    into next is judged only on what differs from git's clean merge of the two."""

    git = LargePullRequestTest.git
    write = CoveredByMergesTest.write
    commit = CoveredByMergesTest.commit
    S = "server/pkg/httpsec/ssrf.go"
    W = ".github/workflows/api-ci.yml"
    N = "server/pkg/authz/new.go"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.d = self.tmp.name
        self.git(d, "init", "-q", "-b", "develop")
        self.lines = [f"line {i}" for i in range(40)]
        self.write(d, self.S, "\n".join(self.lines) + "\n")
        self.write(d, self.W, "name: API CI\n")
        self.write(d, "web/a.tsx", "a\n")
        self.commit(d, "base")
        self.git(d, "branch", "next")
        # develop moves on: a sensitive line, a workflow, a new sensitive file (all acked on develop).
        lines = list(self.lines); lines[30] = "line 30 on develop"
        self.write(d, self.S, "\n".join(lines) + "\n")
        self.write(d, self.W, "name: API CI\non: push\n")
        self.write(d, self.N, "package authz\n")
        self.develop = self.commit(d, "develop moves")
        # next moves on: another line of the same sensitive file (acked on next).
        self.git(d, "checkout", "-q", "next")
        lines = list(self.lines); lines[5] = "line 5 on next"
        self.write(d, self.S, "\n".join(lines) + "\n")
        self.write(d, "web/a.tsx", "a redesigned\n")
        self.next = self.commit(d, "next moves")
        self.git(d, "checkout", "-q", "-b", "sync/develop-into-next-20261113")

    def tearDown(self):
        self.tmp.cleanup()

    def files(self, head):
        names = self.git(self.d, "diff", "--name-only", f"{self.next}...{head}").splitlines()
        return [F(n) for n in names]

    def judged(self, head, integration=None):
        got = sg.sync_counted(self.d, self.next, head, integration or self.develop, self.files(head))
        return None if got is None else (sorted(f.filename for f in got[0]), got[1])

    def merge(self, *extra):
        self.git(self.d, "merge", "-q", "--no-edit", *extra, "develop")

    def test_clean_sync_judges_nothing(self):
        self.merge()
        self.assertEqual(self.judged(self.git(self.d, "rev-parse", "HEAD")), ([], 3))

    def test_edit_hidden_in_the_merge_is_judged(self):
        self.merge("--no-commit")
        self.write(self.d, self.W, "name: API CI\non: push\npermissions: write-all\n")
        head = self.commit(self.d, "evil merge")
        self.assertEqual(self.judged(head), ([self.W], 2))

    def test_commit_after_the_merge_is_judged(self):
        self.merge()
        self.write(self.d, self.N, "package authz // later\n")
        head = self.commit(self.d, "later")
        self.assertEqual(self.judged(head), ([self.N], 2))

    def test_next_change_dropped_by_taking_develop_whole_is_judged(self):
        self.merge("--no-commit")
        self.git(self.d, "checkout", "develop", "--", self.S)
        head = self.commit(self.d, "took develop's file")
        self.assertEqual(self.judged(head)[0], [self.S])

    def test_conflict_resolved_by_hand_is_judged(self):
        self.git(self.d, "checkout", "-q", "develop")
        lines = list(self.lines); lines[5] = "line 5 on develop too"; lines[30] = "line 30 on develop"
        self.write(self.d, self.S, "\n".join(lines) + "\n")
        self.develop = self.commit(self.d, "develop edits the same line")
        self.git(self.d, "checkout", "-q", "sync/develop-into-next-20261113")
        # The merge stops on the conflict (exit 1); it needs an identity to start at all.
        ident = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                 "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        merged = subprocess.run(["git", "-C", self.d, "merge", "-q", "--no-edit", "develop"], capture_output=True,
                                env={**os.environ, **ident})
        self.assertEqual(merged.returncode, 1, merged.stderr)
        self.assertTrue(pathlib.Path(self.d, ".git/MERGE_HEAD").exists())
        lines[5] = "line 5 resolved"
        self.write(self.d, self.S, "\n".join(lines) + "\n")
        head = self.commit(self.d, "resolved")
        self.assertEqual(self.judged(head), ([self.S], 2))

    def test_branch_not_on_develop_is_judged(self):
        self.git(self.d, "checkout", "-q", "-b", "feature", "develop")
        self.write(self.d, self.N, "package authz // unmerged feature\n")
        self.commit(self.d, "feature not on develop")
        self.git(self.d, "checkout", "-q", "sync/develop-into-next-20261113")
        self.git(self.d, "merge", "-q", "--no-edit", "feature")
        head = self.git(self.d, "rev-parse", "HEAD")
        self.assertEqual(self.judged(head), ([self.N], 2))

    def test_pull_request_that_merges_nothing_from_develop_is_judged_whole(self):
        self.write(self.d, self.S, "changed on next\n")
        self.assertIsNone(self.judged(self.commit(self.d, "own change")))

    def test_unknown_commit_judges_everything(self):
        self.merge()
        self.assertIsNone(self.judged(self.git(self.d, "rev-parse", "HEAD"), integration="f" * 40))


class SyncGateTest(unittest.TestCase):
    """cmd_gate applies the sync rule only to a same-repository pull request
    into a branch named in SYNC_BRANCHES, and judges every file on any error."""

    run_gate, pr, routes, at_label = GateTest.run_gate, GateTest.pr, GateTest.routes, GateTest.at_label
    push, ACTIVITY, SENSITIVE = GateTest.push, GateTest.ACTIVITY, GateTest.SENSITIVE

    def sync_routes(self, base="next", head_repo="o/r"):
        pr = self.pr(base=base, head_repo=head_repo, head_ref="sync/develop-into-next-20261113")
        pr["base"]["sha"] = "b" * 40
        routes = self.routes(pr, self.SENSITIVE)
        routes["git/ref/heads/develop"] = {"object": {"sha": "e" * 40}}
        routes[f"rules/branches/{base}"] = []
        return routes

    def run_sync(self, routes, counted, sync_branches="next"):
        calls = []

        def fake_counted(gitdir, base_sha, head_sha, integration_sha, files, env=None):
            calls.append((base_sha, head_sha, integration_sha))
            return counted(files) if callable(counted) else counted
        with mock.patch.dict(os.environ, {"SYNC_BRANCHES": sync_branches}), \
                mock.patch.object(sg, "fetch_pr_commits", lambda *a: None), \
                mock.patch.object(sg, "sync_counted", fake_counted):
            code, fake = self.run_gate("pull_request", {"pull_request": {"number": 7}}, routes)
        return code, fake, calls

    def test_mechanical_sync_passes_without_ack(self):
        code, fake, calls = self.run_sync(self.sync_routes(), lambda files: ([], len(files)))
        self.assertEqual(code, 0)
        self.assertEqual(calls, [("b" * 40, "d" * 40, "e" * 40)])
        self.assertNotIn(("POST", "issues/7/labels", {"labels": ["security-sensitive"]}), fake.writes)

    def test_hand_edit_in_a_sync_still_needs_the_ack(self):
        code, _, calls = self.run_sync(self.sync_routes(), lambda files: (files, 0))
        self.assertEqual((code, len(calls)), (1, 1))

    def test_git_error_judges_every_file(self):
        code, _, _ = self.run_sync(self.sync_routes(), None)
        self.assertEqual(code, 1)

    def test_into_develop_the_rule_does_not_apply(self):
        code, _, calls = self.run_sync(self.sync_routes(base="develop"), lambda files: ([], len(files)))
        self.assertEqual((code, calls), (1, []))

    def test_without_sync_branches_the_rule_does_not_apply(self):
        code, _, calls = self.run_sync(self.sync_routes(), lambda files: ([], len(files)), sync_branches="")
        self.assertEqual((code, calls), (1, []))

    def test_fork_pull_request_gets_no_sync_rule(self):
        code, _, calls = self.run_sync(self.sync_routes(head_repo="fork/r"), lambda files: ([], len(files)))
        self.assertEqual((code, calls), (1, []))

    def test_missing_integration_ref_judges_every_file(self):
        routes = self.sync_routes()
        del routes["git/ref/heads/develop"]
        code, _, calls = self.run_sync(routes, lambda files: ([], len(files)))
        self.assertEqual((code, calls), (1, []))


if __name__ == "__main__":
    unittest.main()
