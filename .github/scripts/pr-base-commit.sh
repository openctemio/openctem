#!/usr/bin/env bash
# pr-base-commit.sh <base-ref>
#
# Prints the base commit that a pull_request run is testing: the first parent
# of the checked-out merge commit (refs/pull/N/merge).
#
# That merge commit is fixed when the run is triggered, while <base-ref>
# (origin/develop) is fetched when the step runs, possibly an hour later. A
# direct comparison of the two (git diff <base-ref> HEAD, and every tool that
# does the same) shows whatever landed in between as removed by the pull
# request. Compare with this commit instead. A three-dot diff or an explicit
# `git merge-base` does not have the problem and needs no change.
#
# Fails, never falls back, when HEAD is not such a merge commit: it must have
# two parents, the first must be in the clone (fetch-depth 0, or at least 2),
# and it must be part of <base-ref>'s history. The last test refuses a checkout
# of the pull request's own branch whose tip happens to be a merge: its first
# parent is the author's commit, and a comparison with it would hide changes.
#
# Tests: .github/scripts/pr-base-commit.test.sh
set -euo pipefail
ref="${1:?usage: pr-base-commit.sh <base-ref>}"
die() { echo "::error::pr-base-commit: $*" >&2; exit 1; }

git rev-parse -q --verify "${ref}^{commit}" >/dev/null || die "the base $ref is not in this clone; fetch it first"
# The commit object names its parents even when a shallow clone lacks them.
parents="$(git cat-file commit HEAD | sed -n '/^$/q; s/^parent //p')"
[[ "$(grep -c . <<<"$parents")" -eq 2 ]] \
  || die "HEAD ($(git rev-parse HEAD)) is not the pull request's merge commit: it does not have two parents. Check out refs/pull/N/merge, the default of a pull_request run"
base="$(head -n1 <<<"$parents")"
git cat-file -e "${base}^{commit}" 2>/dev/null \
  || die "the first parent of HEAD ($base) is not in this clone; the checkout needs fetch-depth 0 (or at least 2)"
git merge-base --is-ancestor "$base" "$ref" \
  || die "the first parent of HEAD ($base) is not part of $ref: HEAD is not the pull request merged into its base"
echo "$base"
