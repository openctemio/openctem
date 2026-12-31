#!/usr/bin/env python3
"""The copy of the skills that is built into the server.

  python3 scripts/skills_manifest.py --check      fail when the copy was changed here
  python3 scripts/skills_manifest.py --from DIR   replace it by the package in DIR

The skills are written, tried and versioned in a repository of their own; DIR
is a clone of it with everything committed. Here is a copy of one commit,
named in pack.lock.json, so that get_guide and the downloads always fit the
tools of this server. Change a skill there, never here.
Rules: server/docs/specs/agent-skills.md.
"""
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

PACK = pathlib.Path(__file__).resolve().parent.parent / "server/internal/app/skillpack"
MANIFEST = "manifest.json"
LOCK = "pack.lock.json"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def listed(folder):
    """The hashes of the package's files. A path that leaves the folder is refused."""
    files = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))["files"]
    for name in files:
        p = pathlib.PurePosixPath(name)
        if p.is_absolute() or ".." in p.parts or name in ("", MANIFEST):
            raise SystemExit(f"skills: {MANIFEST} lists {name!r}")
    return files


def problems(pack):
    folder, out = pack / "files", []
    lock = json.loads((pack / LOCK).read_text(encoding="utf-8"))
    if sha(folder / MANIFEST) != lock["manifest_sha256"]:
        out.append(f"{MANIFEST} is not the one of {LOCK}")
    files = listed(folder)
    here = {p.relative_to(folder).as_posix(): p for p in folder.rglob("*") if p.is_file()}
    out += [f"{name} is missing" for name in sorted(files.keys() - here.keys())]
    out += [f"{name} is not part of the package" for name in sorted(here.keys() - files.keys() - {MANIFEST})]
    out += [f"{name} was changed" for name in sorted(files.keys() & here.keys()) if sha(here[name]) != files[name]]
    return out


def take(source, pack):
    """Copies exactly the files the manifest lists, and pins the commit."""

    def git(*args):
        return subprocess.run(["git", "-C", str(source), *args], check=True, capture_output=True, text=True).stdout.strip()

    if git("status", "--porcelain"):
        raise SystemExit(f"skills: {source} has changes that are not committed")
    files = listed(source)
    for name, want in files.items():
        if (source / name).is_symlink() or sha(source / name) != want:
            raise SystemExit(f"skills: {name} does not fit {MANIFEST}. Run scripts/build.py there")
    folder = pack / "files"
    shutil.rmtree(folder, ignore_errors=True)
    for name in [*files, MANIFEST]:
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, folder / name)
    lock = {
        "version": json.loads((folder / MANIFEST).read_text(encoding="utf-8"))["version"],
        "commit": git("rev-parse", "HEAD"),
        "manifest_sha256": sha(folder / MANIFEST),
    }
    (pack / LOCK).write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")


def main(argv):
    if len(argv) == 2 and argv[0] == "--from":
        take(pathlib.Path(argv[1]).resolve(), PACK)
    elif argv != ["--check"]:
        raise SystemExit(__doc__)
    if bad := problems(PACK):
        raise SystemExit("skills: " + "; ".join(bad) + ". Change the skills in their own repository, then run "
                         "python3 scripts/skills_manifest.py --from <clone>")


if __name__ == "__main__":
    main(sys.argv[1:])
