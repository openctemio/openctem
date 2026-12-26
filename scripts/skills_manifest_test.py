#!/usr/bin/env python3
"""Tests for skills_manifest.py. Run: python3 scripts/skills_manifest_test.py"""
import json
import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import skills_manifest as sm  # noqa: E402

SKILL = "skills/openctem-my-work-today/SKILL.md"


class ManifestTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name) / "skills"
        shutil.copytree(sm.ROOT, self.root)

    def test_committed_files_are_current(self):
        self.assertEqual(sm.stale(self.root), [], "run python3 scripts/skills_manifest.py")

    def test_a_changed_skill_makes_the_manifest_stale(self):
        with (self.root / SKILL).open("a") as f:
            f.write("more\n")
        self.assertEqual(sm.stale(self.root), [sm.MANIFEST])

    def test_a_file_that_was_added_or_removed_makes_it_stale(self):
        (self.root / "extra.md").write_text("x")
        self.assertEqual(sm.stale(self.root), [sm.MANIFEST])
        (self.root / "extra.md").unlink()
        self.assertEqual(sm.stale(self.root), [])
        (self.root / "LICENSE").unlink()
        self.assertEqual(sm.stale(self.root), [sm.MANIFEST])

    def test_a_plugin_file_edited_by_hand_is_stale(self):
        (self.root / "plugin.json").write_text("{}\n")
        self.assertEqual(sm.stale(self.root), ["plugin.json"])

    def test_the_copy_in_the_server_is_current(self):
        self.assertEqual(sm.stale_copy(sm.ROOT, sm.COPY), [], "run python3 scripts/skills_manifest.py")

    def test_the_copy_follows_a_changed_a_new_and_a_removed_file(self):
        copy = self.root.parent / "copy"
        sm.write_copy(self.root, copy)
        (self.root / SKILL).write_text("changed")
        (self.root / "new.md").write_text("new")
        (self.root / "LICENSE").unlink()
        self.assertEqual(sm.stale_copy(self.root, copy), ["LICENSE", "new.md", SKILL])
        sm.write_copy(self.root, copy)
        self.assertEqual(sm.stale_copy(self.root, copy), [])

    def test_every_plugin_file_says_the_same_version(self):
        for name in ("plugin.json", ".claude-plugin/plugin.json", "gemini-extension.json", sm.MANIFEST):
            self.assertEqual(json.loads((self.root / name).read_text())["version"], sm.VERSION, name)

    def test_a_header_line_nobody_can_read_fails(self):
        path = self.root / SKILL
        path.write_text(path.read_text().replace("license: Apache-2.0", "license Apache-2.0"))
        with self.assertRaises(SystemExit):
            sm.render(self.root)


if __name__ == "__main__":
    unittest.main()
