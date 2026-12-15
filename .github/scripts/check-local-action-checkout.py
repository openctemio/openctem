#!/usr/bin/env python3
"""A job that runs a local action (uses: ./...) must check out the repository first.

GitHub resolves `uses: ./.github/actions/x` in the job's workspace; without an
earlier actions/checkout the step fails with "Can't find 'action.yml'". A job
that only runs on a tag (the image signing of docker-publish) never meets this
on a pull request, so it is checked here, statically, for every workflow.

Usage: check-local-action-checkout.py [workflow.yml ...]  (default: every
.github/workflows/*.yml). Exit 1 on a finding.
"""
import glob
import sys

import yaml


def findings(path):
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f) or {}
    out = []
    for name, job in (doc.get("jobs") or {}).items():
        checked_out = False
        for step in (job or {}).get("steps") or []:
            uses = (step or {}).get("uses") or ""
            if uses.startswith("actions/checkout"):
                checked_out = True
            elif uses.startswith("./") and not checked_out:
                out.append(f"{path}: job {name}: step {step.get('name', uses)!r} uses {uses} before any actions/checkout")
    return out


def main(argv):
    paths = argv or sorted(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml"))
    problems = [p for path in paths for p in findings(path)]
    for p in problems:
        print(f"::error::{p}")
    if problems:
        return 1
    print(f"local actions: every job checks out first ({len(paths)} workflows)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
