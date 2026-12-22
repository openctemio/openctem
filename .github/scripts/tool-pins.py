#!/usr/bin/env python3
"""Compare the tool versions pinned inline in this repository with the newest
stable upstream releases.

  python3 .github/scripts/tool-pins.py [--manifest FILE] [--report FILE]

The pins are listed in .github/tool-pins.tsv (tab separated): the tool name,
its GitHub repository, where upstream versions come from (`releases` or
`tags`), the highest major version we follow (`-` for no limit), the file that
holds the pin, a regular expression with exactly one group that captures the
pinned version, and flags (`optional` = the pin may not exist yet,
`checksum` = a SHA-256 sits next to the pin and must be updated with it).

A pin that cannot be found, or a repository that cannot be read, fails the
run: a renamed variable must not turn the freshness check into a check of
nothing. It is listed in the report, and the other pins are still compared.

An organization may refuse the job's token (an IP allow list) although its
repository is public; the tags are then read with git, without a token.

Exit code: 0 when every pin is current, 10 when at least one needs a bump, 20
when at least one could not be checked (the report is written in all three),
1 on an error. The workflow .github/workflows/tool-pins.yml turns the report
into one issue.

For tests, TOOL_PINS_FIXTURE names a JSON file {"owner/repo": ["v1.2.3", ...]}
that replaces the GitHub API; null is a repository that cannot be read.
"""
import argparse
import json
import os
import re
import subprocess
import sys

STABLE = re.compile(r"^v?(\d+)\.(\d+)(?:\.(\d+))?$")
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def parse(tag):
    m = STABLE.match(tag.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def read_manifest(path):
    rows = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) not in (6, 7):
                raise SystemExit(f"{path}:{n}: expected 6 or 7 tab separated columns, got {len(cols)}")
            name, repo, source, major, file, regex = cols[:6]
            flags = set(filter(None, (cols[6] if len(cols) == 7 else "").split(",")))
            if source not in ("releases", "tags"):
                raise SystemExit(f"{path}:{n}: source must be releases or tags")
            if re.compile(regex).groups != 1:
                raise SystemExit(f"{path}:{n}: the regular expression needs exactly one group")
            rows.append(dict(name=name, repo=repo, source=source,
                             major=None if major == "-" else int(major),
                             file=file, regex=regex, flags=flags, line=n))
    return rows


class NotChecked(Exception):
    """This pin could not be compared; the others still are."""


def gh_json(endpoint):
    out = subprocess.run(["gh", "api", endpoint], capture_output=True, text=True)
    if out.returncode != 0:
        print(f"gh api {endpoint} failed: {out.stderr.strip()}", file=sys.stderr)
        raise NotChecked()
    return json.loads(out.stdout)


def git_tags(repo):
    """The tags of a public repository, read without a token."""
    env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    out = subprocess.run(["git", "-c", "credential.helper=", "ls-remote", "--tags", "--refs",
                          f"https://github.com/{repo}"], capture_output=True, text=True, env=env, timeout=60)
    if out.returncode != 0:
        print(f"git ls-remote {repo} failed: {out.stderr.strip()}", file=sys.stderr)
        raise NotChecked(f"the versions of {repo} could not be read")
    return [line.rsplit("refs/tags/", 1)[1] for line in out.stdout.splitlines() if "refs/tags/" in line]


def upstream_tags(repo, source, fixture):
    if fixture is not None:
        if fixture.get(repo, []) is None:
            raise NotChecked(f"the versions of {repo} could not be read")
        return fixture.get(repo, [])
    try:
        return api_tags(repo, source)
    except NotChecked:
        return git_tags(repo)


def api_tags(repo, source):
    names = []
    for page in range(1, 4):
        if source == "releases":
            items = gh_json(f"repos/{repo}/releases?per_page=100&page={page}")
            names += [i["tag_name"] for i in items if not i.get("prerelease") and not i.get("draft")]
        else:
            items = gh_json(f"repos/{repo}/tags?per_page=100&page={page}")
            names += [i["name"] for i in items]
        if len(items) < 100:
            break
    return names


def latest(tags, max_major, calendar):
    best = None
    for t in tags:
        v = parse(t)
        if v is None or (max_major is not None and v[0] > max_major):
            continue
        # Some repositories carry two schemes (v0.8.2 and 2026.2.2): stay on
        # the scheme of the pin.
        if (v[0] >= 1000) != calendar:
            continue
        if best is None or v > best[0]:
            best = (v, t)
    return best[1] if best else None


def compare(r, root, fixture, cache):
    """One manifest row -> its pins with the newest version; None when an
    optional pin is not there yet."""
    path = os.path.join(root, r["file"])
    if not os.path.exists(path):
        if "optional" in r["flags"]:
            return None
        raise NotChecked(f"{r['file']} does not exist (manifest line {r['line']})")
    with open(path, encoding="utf-8") as fh:
        found = re.findall(r["regex"], fh.read(), flags=re.M)
    if not found:
        if "optional" in r["flags"]:
            return None
        raise NotChecked(f"no pin matches in {r['file']} (manifest line {r['line']}); "
                         "fix the pattern or remove the entry")
    key = (r["repo"], r["source"])
    if key not in cache:
        cache[key] = upstream_tags(r["repo"], r["source"], fixture)
    out = []
    for pinned in sorted(set(found)):
        pv = parse(pinned)
        if pv is None:
            raise NotChecked(f"pinned value {pinned!r} in {r['file']} is not a version")
        newest = latest(cache[key], r["major"], pv[0] >= 1000)
        if newest is None:
            raise NotChecked(f"no stable upstream version found for {r['repo']}")
        out.append(dict(r, pinned=pinned, newest=newest))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=os.path.join(REPO_ROOT, ".github", "tool-pins.tsv"))
    ap.add_argument("--root", default=REPO_ROOT, help="directory the pin files are relative to")
    ap.add_argument("--report", help="write the markdown report here")
    args = ap.parse_args()

    fixture = None
    if os.environ.get("TOOL_PINS_FIXTURE"):
        with open(os.environ["TOOL_PINS_FIXTURE"], encoding="utf-8") as fh:
            fixture = json.load(fh)

    rows = read_manifest(args.manifest)
    cache = {}
    outdated, current, skipped, unchecked = [], [], [], []
    for r in rows:
        try:
            pins = compare(r, args.root, fixture, cache)
        except (NotChecked, subprocess.TimeoutExpired) as err:
            unchecked.append(f"{r['name']}: {err}")
            continue
        if pins is None:
            skipped.append(r)
        for row in pins or []:
            (outdated if parse(row["newest"]) > parse(row["pinned"]) else current).append(row)

    lines = []
    if outdated:
        lines += ["Pinned tools with a newer stable release. Open one pull request that bumps the pins,",
                  "so CI runs on the change. Where a SHA-256 is listed, update it from the release's checksums.",
                  "",
                  "| Tool | Pinned | Newest | File | Note |",
                  "|---|---|---|---|---|"]
        for o in outdated:
            note = []
            if "checksum" in o["flags"]:
                note.append("update the SHA-256 next to the pin")
            if parse(o["newest"])[0] > parse(o["pinned"])[0]:
                note.append("new major version: read the release notes")
            if o["major"] is not None:
                note.append(f"stays on major {o['major']} on purpose")
            lines.append(f"| [{o['name']}](https://github.com/{o['repo']}) | `{o['pinned']}` | `{o['newest']}` "
                         f"| `{o['file']}` | {'; '.join(note)} |")
        lines.append("")
    if unchecked:
        lines += ["Not checked, fix these first:", ""] + [f"- {u}" for u in unchecked] + [""]
    lines.append(f"{len(current)} pin(s) current, {len(outdated)} to bump"
                 + (f", {len(skipped)} not present yet" if skipped else "")
                 + (f", {len(unchecked)} not checked" if unchecked else "") + ".")
    report = "\n".join(lines) + "\n"
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(report)
    sys.stdout.write(report)
    return 20 if unchecked else 10 if outdated else 0


if __name__ == "__main__":
    sys.exit(main())
