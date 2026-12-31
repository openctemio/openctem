#!/usr/bin/env python3
"""Tests for skills_manifest.py. Run: python3 scripts/skills_manifest_test.py"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import skills_manifest as sm  # noqa: E402

SKILL = "skills/openctem-my-work-today/SKILL.md"


class CopyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pack = pathlib.Path(tmp.name) / "pack"
        shutil.copytree(sm.PACK, self.pack)
        self.files = self.pack / "files"
        # A clone of the skills, as far as an import reads it.
        self.source = pathlib.Path(tmp.name) / "source"
        shutil.copytree(self.files, self.source)
        self.git("init", "-q")
        self.commit()

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.source), "-c", "user.name=t", "-c", "user.email=t@example.com",
                        "-c", "core.hooksPath=/dev/null", *args], check=True, capture_output=True)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "x")

    def write_manifest(self, folder, change):
        path = folder / sm.MANIFEST
        manifest = json.loads(path.read_text())
        change(manifest)
        path.write_text(json.dumps(manifest))

    def test_the_committed_copy_is_whole(self):
        self.assertEqual(sm.problems(sm.PACK), [])

    def test_a_skill_changed_here_is_found(self):
        with (self.files / SKILL).open("a") as f:
            f.write("more\n")
        self.assertEqual(sm.problems(self.pack), [f"{SKILL} was changed"])

    def test_a_skill_changed_here_with_its_hash_is_found(self):
        with (self.files / SKILL).open("a") as f:
            f.write("more\n")
        self.write_manifest(self.files, lambda m: m["files"].update({SKILL: sm.sha(self.files / SKILL)}))
        self.assertEqual(sm.problems(self.pack), [f"{sm.MANIFEST} is not the one of {sm.LOCK}"])

    def test_a_file_that_was_added_or_removed_is_found(self):
        (self.files / "extra.md").write_text("x")
        (self.files / "LICENSE").unlink()
        self.assertEqual(sm.problems(self.pack), ["LICENSE is missing", "extra.md is not part of the package"])

    def test_an_import_takes_the_listed_files_only(self):
        (self.source / SKILL).write_text("new\n")
        self.write_manifest(self.source, lambda m: m["files"].update({SKILL: sm.sha(self.source / SKILL)}))
        (self.source / "AGENTS.md").write_text("for people who write skills\n")
        self.commit()
        sm.take(self.source, self.pack)
        self.assertEqual(sm.problems(self.pack), [])
        self.assertEqual((self.files / SKILL).read_text(), "new\n")
        self.assertFalse((self.files / "AGENTS.md").exists())
        head = subprocess.run(["git", "-C", str(self.source), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
        self.assertEqual(json.loads((self.pack / sm.LOCK).read_text())["commit"], head.stdout.strip())

    def test_an_import_refuses_what_is_not_committed(self):
        (self.source / "notes.md").write_text("x")
        with self.assertRaises(SystemExit):
            sm.take(self.source, self.pack)
        self.assertEqual(sm.problems(self.pack), [])

    def test_an_import_refuses_a_file_that_does_not_fit_the_manifest(self):
        (self.source / SKILL).write_text("new\n")
        self.commit()
        with self.assertRaises(SystemExit):
            sm.take(self.source, self.pack)
        self.assertEqual(sm.problems(self.pack), [])

    def test_an_import_refuses_a_path_outside_of_the_folder(self):
        for name in ("../x", "/etc/hostname", sm.MANIFEST):
            self.write_manifest(self.source, lambda m, n=name: m.update({"files": {n: "0"}}))
            self.commit()
            with self.assertRaises(SystemExit):
                sm.take(self.source, self.pack)
            self.assertEqual(sm.problems(self.pack), [])


if __name__ == "__main__":
    unittest.main()
