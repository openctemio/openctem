#!/usr/bin/env python3
"""Package files of skills/: the plugin files of the clients, manifest.json, and
the copy that is built into the server.

  python3 scripts/skills_manifest.py          write them
  python3 scripts/skills_manifest.py --check  fail when one is stale

The skills themselves (skills/skills/<name>/) are the only source. What a
client needs beyond the open skill format is written here, never into a skill.
Rules: server/docs/specs/agent-skills.md.
"""
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / "skills"
# The server serves the skills too, and cannot embed a file outside its module.
COPY = ROOT.parent / "server/internal/app/skillpack/files"

# The version of the package: raise it with every change of a skill.
VERSION = "1.0.0"
NAME = "openctem"
DISPLAY_NAME = "OpenCTEM"
DESCRIPTION = "Skills that show an AI application how to work with OpenCTEM: what needs me today, and do we have this CVE."
LICENSE = "Apache-2.0"
HOMEPAGE = "https://docs.openctem.io"
REPOSITORY = "https://github.com/openctemio/openctem"
AUTHOR = {"name": "OpenCTEM"}
# The version of the plugin format that the clients' own pages show.
PLUGIN_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"

MANIFEST = "manifest.json"
FIELD = re.compile(r'^(  )?([a-z-]+): "?(.*?)"?$')


def text_of(value):
    return json.dumps(value, indent=2, ensure_ascii=True) + "\n"


def header(path):
    """The fields of a SKILL.md header, those of metadata as metadata.<key>."""
    lines = path.read_text(encoding="utf-8").split("\n")
    if lines[0] != "---" or "---" not in lines[1:]:
        raise SystemExit(f"{path}: no header between two --- lines")
    out = {}
    for line in lines[1 : lines.index("---", 1)]:
        if line == "metadata:":
            continue
        m = FIELD.match(line)
        if not m:
            raise SystemExit(f"{path}: cannot read the header line {line!r}")
        out[("metadata." if m[1] else "") + m[2]] = m[3]
    return out


def skills(root):
    out = []
    for path in sorted((root / "skills").glob("*/SKILL.md")):
        h = header(path)
        out.append({
            "name": h["name"],
            "version": h["metadata.version"],
            "openctem_min_version": h["metadata.openctem-min-version"],
            "description": h["description"].split(". ")[0] + ".",
        })
    if not out:
        raise SystemExit(f"{root}: no skill found")
    return out


def plugin_files():
    """Every generated file but the manifest, by path in the folder."""
    common = {"name": NAME, "version": VERSION, "description": DESCRIPTION}
    about = {"author": AUTHOR, "homepage": HOMEPAGE, "repository": REPOSITORY, "license": LICENSE}
    return {
        # Open plugin format: Codex, Copilot CLI, Cursor, VS Code and others.
        "plugin.json": text_of({"$schema": PLUGIN_SCHEMA, **common, **about}),
        # Claude Code: the folder is a marketplace with one plugin, itself.
        ".claude-plugin/plugin.json": text_of({**common, **about}),
        ".claude-plugin/marketplace.json": text_of({
            "name": NAME,
            "description": DESCRIPTION,
            "owner": AUTHOR,
            "plugins": [{"name": NAME, "source": "./", "description": DESCRIPTION}],
        }),
        # Codex: the same, in its own marketplace file.
        ".agents/plugins/marketplace.json": text_of({
            "name": NAME,
            "interface": {"displayName": DISPLAY_NAME},
            "plugins": [{
                "name": NAME,
                "source": {"source": "local", "path": "./"},
                "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"},
                "category": "Security",
            }],
        }),
        # Gemini CLI: an extension; it finds the skills in skills/.
        "gemini-extension.json": text_of(common),
    }


def files_of(root):
    return {p.relative_to(root).as_posix(): p for p in sorted(root.rglob("*")) if p.is_file()}


def render(root):
    """Every generated file by path, the manifest last."""
    out = plugin_files()
    sums = {name: path.read_bytes() for name, path in files_of(root).items() if name != MANIFEST}
    sums.update({name: text.encode() for name, text in out.items()})
    out[MANIFEST] = text_of({
        "name": NAME,
        "version": VERSION,
        "license": LICENSE,
        "skills": skills(root),
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(sums.items())},
    })
    return out


def stale(root):
    out = []
    for name, text in render(root).items():
        path = root / name
        if not path.is_file() or path.read_text(encoding="utf-8") != text:
            out.append(name)
    return out


def stale_copy(root, copy):
    """Files that differ between the folder and the server's copy of it."""
    want = {name: path.read_bytes() for name, path in files_of(root).items()}
    have = {name: path.read_bytes() for name, path in files_of(copy).items()}
    return sorted(name for name in want.keys() | have.keys() if want.get(name) != have.get(name))


def write_copy(root, copy):
    want = files_of(root)
    for name in stale_copy(root, copy):
        path = copy / name
        if name in want:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(want[name].read_bytes())
        else:
            path.unlink()


def main(argv):
    if argv not in ([], ["--check"]):
        raise SystemExit(__doc__)
    old = stale(ROOT) + [f"the server's copy of {name}" for name in stale_copy(ROOT, COPY)]
    if argv:
        if old:
            raise SystemExit("skills/: " + ", ".join(old) + " out of date. Run python3 scripts/skills_manifest.py")
        return
    for name, text in render(ROOT).items():
        path = ROOT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    write_copy(ROOT, COPY)
    print("wrote " + (", ".join(old) or "nothing new"))


if __name__ == "__main__":
    main(sys.argv[1:])
