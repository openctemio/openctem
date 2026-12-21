#!/usr/bin/env bash
# Tests for pr-base-commit.sh. Run: bash .github/scripts/pr-base-commit.test.sh
# Builds throwaway git repositories; touches nothing in this one.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/pr-base-commit.sh"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
pass=0 failed=0
expect() { # expect <name> <0|1> <repo> <ref> <output-substring>
  local out rc=0
  out="$(cd "$3" && bash "$script" "$4" 2>&1)" || rc=$?
  if [[ "$rc" -ne "$2" || "$out" != *"$5"* ]]; then
    echo "FAIL: $1 (exit $rc, want $2)"; echo "$out"; failed=$((failed + 1))
  else echo "ok:   $1"; pass=$((pass + 1)); fi
}
c() { git -C "$d" commit -q --allow-empty -m "$1"; }

d="$tmp/r"; git init -q -b develop "$d"
git -C "$d" config user.name t; git -C "$d" config user.email t@example.invalid
c base; git -C "$d" checkout -q -b pr; c change
git -C "$d" checkout -q develop; c "develop at the run's trigger"
want="$(git -C "$d" rev-parse develop)"
git -C "$d" checkout -q --detach develop; git -C "$d" merge -q --no-ff -m merge pr
git -C "$d" tag run
expect "merge commit prints its base" 0 "$d" develop "$want"
git -C "$d" checkout -q develop; c "develop moved on"; git -C "$d" checkout -q run
expect "a base that moved on changes nothing" 0 "$d" develop "$want"
expect "a missing base ref fails" 1 "$d" origin/gone "is not in this clone"

git -C "$d" checkout -q pr
expect "a branch tip fails" 1 "$d" develop "does not have two parents"
git -C "$d" merge -q --no-ff -m "sync with develop" develop
expect "a branch tip that merged the base fails" 1 "$d" develop "is not part of develop"

git clone -q --depth 1 --branch run "file://$d" "$tmp/shallow" 2>/dev/null
git -C "$tmp/shallow" fetch -q --depth 1 origin develop:refs/remotes/origin/develop
expect "a shallow checkout fails" 1 "$tmp/shallow" origin/develop "needs fetch-depth 0"

echo "$pass passed, $failed failed"
[[ "$failed" -eq 0 ]]
