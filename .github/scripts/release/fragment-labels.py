#!/usr/bin/env python3
"""Write {fragment file: [release-note labels]} for a release's changelog fragments.

  fragment-labels.py [--repo-dir DIR] [--github-repo OWNER/REPO] [--out FILE]
                     [--since TAG] [--picks "SHA ..."]

--since TAG takes only the fragments the tree of TAG (the last release) lacks,
the rule of `changelog.py --since-previous`. --picks (a hotfix) takes only the
fragments the picked commits add.

The result feeds `server/scripts/changelog.py preview|release --labels FILE`,
which groups the fragments under operator headings (migrations, destructive
migrations, identity changes, API contract changes). The labels start with
`notes:`. A heading must be true, so:

  - one `git log` pass finds the commit that added each fragment, and GitHub is
    asked once per distinct commit which pull request it belongs to;
  - a pull request that adds one fragment of the release gives it its labels
    (set by .github/scripts/pr-labels.py or by hand);
  - a pull request that adds more than one carries several changes, so its
    labels are not spread: each fragment is judged by the files of the commit
    that added it (the rules of pr-labels.py), and only when that commit adds
    no other fragment. The same applies to every pull request when any lookup
    failed, because then their sizes are unknown;
  - a hotfix asks nothing: a pick that adds one fragment is judged by the files
    it brings, otherwise by the adding commits as above.

A fragment whose lookup failed, or that has no pull request, is reported on
stderr and gets no labels. Nothing here is fatal for the release: the notes
just lack the operator heading for that fragment.
"""
import argparse
import collections
import concurrent.futures
import importlib.util
import json
import os
import pathlib
import subprocess
import sys

PREFIX = "notes:"
HERE = pathlib.Path(__file__).resolve().parent
PARALLEL = 4


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(mod)
    return mod


changelog = load("changelog", HERE.parents[2] / "server" / "scripts" / "changelog.py")
pr_labels = load("pr_labels", HERE.parent / "pr-labels.py")
FRAGMENT_DIR = "server/changelog.d"


def warn(msg):
    print(f"fragment-labels: {msg}", file=sys.stderr)


class Repo:
    def __init__(self, path):
        self.path = path

    def git(self, *args):
        p = subprocess.run(["git", "-C", self.path, "-c", "core.quotepath=off", *args],
                           capture_output=True, text=True, errors="replace")
        if p.returncode != 0:
            warn(f"git {args[0]} failed: {p.stderr.strip()}")
            return ""
        return p.stdout

    def adding_commits(self, revs):
        """({fragment: newest commit that added it}, {commit: fragments it added})."""
        added, per_commit, sha = {}, collections.Counter(), ""
        out = self.git("log", "--no-renames", "--diff-filter=A", "--format=@%H", "--name-only",
                       *revs, "--", FRAGMENT_DIR)
        for line in out.splitlines():
            if line.startswith("@"):
                sha = line[1:]
            elif is_fragment(line):
                name = line.rsplit("/", 1)[1]
                added.setdefault(name, sha)
                per_commit[sha] += 1
        return added, per_commit

    def files(self, commit):
        """The files a commit brings (against its first parent), shaped like
        the entries of GitHub's pulls/files that pr-labels.py reads."""
        span = (f"{commit}^1", commit)
        out = []
        status_of = self.git("diff", "--no-renames", "--name-status", *span)
        for line in status_of.splitlines():
            code, _, path = line.partition("\t")
            f = {"filename": path, "status": {"A": "added", "D": "removed"}.get(code, "modified")}
            # Only these two are judged by their lines.
            if path == "server/go.mod" or (path.startswith("server/migrations/") and path.endswith(".up.sql")):
                f["patch"] = self.git("diff", "--no-renames", *span, "--", path)
            out.append(f)
        return out


def is_fragment(path):
    return path.startswith(FRAGMENT_DIR + "/") and path.endswith(".md") and not path.endswith("/README.md")


def lookup(repo_dir, github_repo, sha):
    """The pull requests of a commit, or None when GitHub could not say."""
    env = dict(os.environ)
    env.setdefault("GH_RETRY_ATTEMPTS", "3")
    env.setdefault("GH_RETRY_DELAY", "5")
    p = subprocess.run(["bash", str(HERE / "gh-retry.sh"), "api", f"repos/{github_repo}/commits/{sha}/pulls"],
                       cwd=repo_dir, env=env, capture_output=True, text=True)
    if p.returncode == 0:
        try:
            return json.loads(p.stdout or "[]")
        except ValueError:
            pass
    warn(f"pull request lookup failed for {sha[:12]}: {p.stderr.strip()[-300:]}")
    return None


def from_commit(repo, sha, per_commit):
    return pr_labels.labels_for(repo.files(sha)) if per_commit[sha] == 1 else []


def train_labels(repo, github_repo, names):
    added, per_commit = repo.adding_commits(["HEAD"])
    commits = sorted({added[n] for n in names if n in added})
    with concurrent.futures.ThreadPoolExecutor(PARALLEL) as pool:
        pulls = dict(zip(commits, pool.map(lambda s: lookup(repo.path, github_repo, s), commits)))
    sizes = collections.Counter(pr["number"] for n in names for pr in pulls.get(added.get(n)) or [])
    sizes_known = None not in pulls.values()

    result, unresolved = {}, []
    for name in names:
        sha = added.get(name)
        prs = pulls.get(sha)
        if not prs:
            unresolved.append(name)
            why = "no commit adds it" if not sha else \
                f"{'lookup failed' if prs is None else 'no pull request'} for {sha[:12]}"
            warn(f"{name}: {why}")
        elif sizes_known and all(sizes[pr["number"]] == 1 for pr in prs):
            result[name] = sorted({lb["name"] for pr in prs for lb in pr.get("labels", [])
                                   if lb["name"].startswith(PREFIX)})
        else:
            result[name] = from_commit(repo, sha, per_commit)
    return result, unresolved


def pick_fragments(repo, picks):
    """{pick: the fragments it adds}."""
    out = {}
    for pick in picks:
        diff = repo.git("diff", "--no-renames", "--diff-filter=A", "--name-only",
                        f"{pick}^1", pick, "--", FRAGMENT_DIR)
        out[pick] = [line.rsplit("/", 1)[1] for line in diff.splitlines() if is_fragment(line)]
    return out


def hotfix_labels(repo, by_pick):
    added, per_commit = repo.adding_commits(["HEAD", *by_pick])
    result = {}
    for pick, names in by_pick.items():
        for name in names:
            if len(names) == 1:
                result[name] = pr_labels.labels_for(repo.files(pick))
            elif name in added:
                result[name] = from_commit(repo, added[name], per_commit)
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-dir", default=".")
    ap.add_argument("--github-repo", default=os.environ.get("GITHUB_REPOSITORY", "openctemio/openctem"))
    ap.add_argument("--out", default="-")
    ap.add_argument("--since", help="the last release's tag: leave out the fragments its tree has")
    ap.add_argument("--picks", default="", help="hotfix: the commits to be cherry-picked")
    args = ap.parse_args()

    repo = Repo(args.repo_dir)
    changelog.ROOT = pathlib.Path(args.repo_dir).resolve()
    released = changelog.names_at(args.since) if args.since else set()
    picks = [p for p in args.picks.split() if not p.startswith("-")]  # never a git option

    if picks:
        by_pick = {p: [n for n in names if n not in released]
                   for p, names in pick_fragments(repo, picks).items()}
        names = sorted({n for ns in by_pick.values() for n in ns})
        result, unresolved = hotfix_labels(repo, by_pick), []
    else:
        frag_dir = pathlib.Path(args.repo_dir, FRAGMENT_DIR)
        names = sorted(p.name for p in frag_dir.glob("*.md")
                       if p.name != "README.md" and p.name not in released)
        result, unresolved = train_labels(repo, args.github_repo, names)

    result = {n: labels for n, labels in result.items() if labels}
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
    else:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    warn(f"{len(names)} fragment(s), {len(result)} with operator labels, "
         f"{len(unresolved)} without a pull request")
    return 0


if __name__ == "__main__":
    sys.exit(main())
