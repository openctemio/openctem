#!/usr/bin/env python3
"""Fails when a `go test -json` run skipped a test that .github/test-skips.txt
does not name (server/docs/specs/skipped-tests.md).

    check_test_skips.py <go-test-json-file>   the skips of a run
    check_test_skips.py --shorter <git-ref>   the list is not longer than at <git-ref>
"""
import json
import subprocess
import sys

LIST = ".github/test-skips.txt"
MODULE = "github.com/openctemio/openctem/server/"


def parse(text):
    """{(package, test): reason} of the list; a line is `package test | reason`."""
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, reason = line.partition(" | ")
        package, _, test = name.partition(" ")
        if not sep or not reason.strip() or not test.strip():
            raise ValueError(f"{LIST}:{n}: want `package test | reason`")
        key = (package, test.strip())
        if key in out:
            raise ValueError(f"{LIST}:{n}: named twice")
        out[key] = reason.strip()
    return out


def results(lines):
    """{(package, test): (last action, output)} of a go test -json stream."""
    done, output = {}, {}
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if not isinstance(e, dict) or not e.get("Test"):
            continue
        key = (e.get("Package", "").removeprefix(MODULE), e["Test"])
        if e.get("Action") == "output":
            output.setdefault(key, []).append(e.get("Output", ""))
        elif e.get("Action") in ("pass", "fail", "skip"):
            done[key] = e["Action"]
    return {k: (a, "".join(output.get(k, []))) for k, a in done.items()}


def reason_of(output):
    """The skip message in a test's output."""
    lines = [x.strip() for x in output.splitlines()]
    lines = [x for x in lines if x and not x.startswith(("=== ", "--- "))]
    return " ".join(lines)[:300] or "no reason given"


def problems(run, allowed):
    out = []
    for (package, test), (action, output) in sorted(run.items()):
        if action == "skip" and (package, test) not in allowed:
            out.append(f"{package} {test} was skipped: {reason_of(output)}")
        if action == "pass" and (package, test) in allowed:
            out.append(f"{package} {test} ran: remove it from {LIST}")
    return out


def main(argv):
    with open(LIST, encoding="utf-8") as f:
        allowed = parse(f.read())
    if len(argv) == 2 and argv[0] == "--shorter":
        old = subprocess.run(["git", "show", f"{argv[1]}:{LIST}"], capture_output=True, text=True, check=False)
        if old.returncode != 0:
            print(f"{LIST} is new: {len(allowed)} tests")
            return 0
        before = len(parse(old.stdout))
        if len(allowed) > before:
            print(f"::error::{LIST} grew from {before} to {len(allowed)}: make the test run in CI instead")
            return 1
        print(f"{LIST}: {len(allowed)} tests, {before} before")
        return 0
    if len(argv) != 1:
        print(__doc__)
        return 2
    with open(argv[0], encoding="utf-8", errors="replace") as f:
        run = results(f)
    bad = problems(run, allowed)
    if bad:
        print(f"::error::Tests were skipped here, or {LIST} is out of date. In CI a test runs or fails:")
        print("\n".join(bad))
        return 1
    skipped = sum(1 for a, _ in run.values() if a == "skip")
    print(f"{len(run)} tests, {skipped} skipped, all named in {LIST}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
