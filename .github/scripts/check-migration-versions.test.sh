#!/usr/bin/env bash
# Tests for check-migration-versions.sh. Run: bash .github/scripts/check-migration-versions.test.sh
# Builds throwaway git repositories; touches nothing in this one.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/check-migration-versions.sh"
pass=0 failed=0

repo() {
  local d; d="$(mktemp -d)"
  git -C "$d" init -q -b main
  git -C "$d" config user.name t; git -C "$d" config user.email t@example.invalid
  mkdir -p "$d/server/migrations/seed"
  echo "$d"
}
mig() { # mig <repo> <version> <name>
  touch "$1/server/migrations/$2_$3.up.sql" "$1/server/migrations/$2_$3.down.sql"
}
commit() { git -C "$1" add -A; git -C "$1" commit -qm "$2"; }

# expect <name> <0|1> <repo> [base] [output-substring]   (LIVE=<ref>: live base)
expect() {
  local name="$1" want="$2" d="$3" base="${4:-}" needle="${5:-}" out rc=0
  out="$(cd "$d" && MIGRATION_DUPLICATE="${MODE:-error}" bash "$script" ${base:+"$base"} ${LIVE:+"$LIVE"} 2>&1)" || rc=$?
  if [[ "$rc" -ne "$want" ]] || [[ -n "$needle" && "$out" != *"$needle"* ]]; then
    echo "FAIL: $name (exit $rc, want $want)"; echo "$out"; failed=$((failed + 1))
  else
    echo "ok:   $name"; pass=$((pass + 1))
  fi
}

# 1. Clean tree, no base.
d="$(repo)"; mig "$d" 000001 a; mig "$d" 000002 b; touch "$d/server/migrations/seed/x.sql"; commit "$d" base
expect "distinct versions pass" 0 "$d"

# 2. Two migrations share a version (the #767/#773 case after both merged).
mig "$d" 000002 c; commit "$d" dup
expect "duplicate version fails" 1 "$d" "" "version 2 is used more than once"

T1=20261027101500 T2=20261027101600 T3=20261026090000

# 3. PR adds a timestamp version: passes.
d="$(repo)"; mig "$d" 000001 a; mig "$d" 000005 b; commit "$d" base
git -C "$d" branch base
mig "$d" "$T1" c; commit "$d" pr
expect "added timestamp version passes" 0 "$d" base

# 4. A timestamp below the base's highest (written earlier, merged later) is fine.
d="$(repo)"; mig "$d" 000001 a; mig "$d" "$T2" b; commit "$d" base
git -C "$d" branch base
mig "$d" "$T3" c; commit "$d" pr
expect "added version below the base max passes" 0 "$d" base

# 4a. A legacy sequential number above the base's passes with a warning; one
# at or below it fails (a takeover would record it as applied), and only
# warns on a pull request (PR CI gives it a timestamp).
d="$(repo)"; mig "$d" 000001 a; mig "$d" 000005 b; commit "$d" base
git -C "$d" branch base
mig "$d" 000006 up; commit "$d" pr
expect "added legacy number above the base's only warns" 0 "$d" base "::warning::server/migrations/000006_up has a sequential version"
mig "$d" 000003 c; commit "$d" pr2
expect "added legacy number below the base's fails" 1 "$d" base "has the sequential version 3, at or below the base's highest (5)"
MODE=warning expect "pull_request: added legacy number below the base's only warns" 0 "$d" base "::warning::server/migrations/000003_c has the sequential version 3"

# 4a'. Once the base has a timestamp version, any added legacy number fails,
# in both modes: a database the earlier tool migrated to a timestamp version
# is past every legacy number, so a takeover would record it without running it.
d="$(repo)"; mig "$d" 000001 a; mig "$d" 000005 b; mig "$d" "$T2" t; commit "$d" base
git -C "$d" branch base
mig "$d" 000006 up; commit "$d" pr
expect "added legacy number after a timestamp version fails" 1 "$d" base "base already has timestamp versions"
MODE=warning expect "pull_request: added legacy number after a timestamp version fails" 1 "$d" base "Renumber with make -C server migration-renumber"
d="$(repo)"; mig "$d" 000001 a; mig "$d" 000005 b; commit "$d" base
git -C "$d" branch base

# 4b. Warning mode: a version the base also uses only warns (PR CI renumbers it).
mig "$d" 000005 dupe; commit "$d" dup
MODE=warning expect "pull_request: same version as a base migration only warns" 0 "$d" base "give this change's copy a new version"
expect "error mode: duplicate version fails" 1 "$d" base "used more than once"

# 4c. Warning mode still fails two added migrations sharing a version.
mig "$d" 000007 x; mig "$d" 000007 y; commit "$d" own-dup
MODE=warning expect "pull_request: two added migrations with one version fail" 1 "$d" base "::error::migration version 7"

# 4d. Malformed versions: not a timestamp, not a legacy number.
for bad in 2026102710150 202610271015000 20261327101500 20260231101500 20261027246000 20251027101500; do
  d="$(repo)"; mig "$d" 000001 a; commit "$d" base
  git -C "$d" branch base
  mig "$d" "$bad" c; commit "$d" pr
  expect "added version $bad fails" 1 "$d" base "must be a UTC timestamp"
done

# 5. Queue: the group ahead already took a version this PR also wrote.
d="$(repo)"; mig "$d" 000005 b; commit "$d" base
mig "$d" 000006 first; commit "$d" "queued ahead"
git -C "$d" branch queue-base
mig "$d" 000006 second; commit "$d" "this pr"
expect "queue: same version as the group ahead fails" 1 "$d" queue-base "used more than once"
MODE=warning expect "warning mode: same version as base only warns" 0 "$d" queue-base "::warning::migration version 6"

# 6. Queue: timestamps of parallel PRs never meet.
d="$(repo)"; mig "$d" 000005 b; mig "$d" "$T2" first; commit "$d" base
git -C "$d" branch queue-base
mig "$d" "$T1" second; commit "$d" "this pr"
expect "queue: an older timestamp behind a newer one passes" 0 "$d" queue-base

# 7. Editing a merged up file fails; editing a down file passes.
d="$(repo)"; mig "$d" 000001 a; mig "$d" 000002 b; commit "$d" base
git -C "$d" branch base
echo "-- note" >> "$d/server/migrations/000001_a.down.sql"; commit "$d" edit-down
expect "fixing a merged down file passes" 0 "$d" base
echo "-- note" >> "$d/server/migrations/000001_a.up.sql"; commit "$d" edit-up
expect "changing a merged up file fails" 1 "$d" base "000001_a.up.sql is changed, but it has merged"

# 7a. The one allowed change to a merged up file: added reviewed lock markers.
d="$(repo)"; mig "$d" 000001 a; commit "$d" base
printf 'SELECT 1;\nUPDATE t SET x = 1;\n' > "$d/server/migrations/000001_a.up.sql"; commit "$d" body
git -C "$d" branch base
printf 'SELECT 1;\n-- lock-ok(dml): one row\nUPDATE t SET x = 1;\n' > "$d/server/migrations/000001_a.up.sql"; commit "$d" marker
expect "adding a lock-ok marker to a merged up file passes" 0 "$d" base "reviewed lock marker added"
printf 'SELECT 1;\n-- lock-ok(dml): one row\nUPDATE t SET x = 2;\n' > "$d/server/migrations/000001_a.up.sql"; commit "$d" marker-and-sql
expect "a marker with a changed statement fails" 1 "$d" base "000001_a.up.sql is changed, but it has merged"
printf 'SELECT 1;\n-- lock-ok(dml): one row\n-- see RFC\nUPDATE t SET x = 1;\n' > "$d/server/migrations/000001_a.up.sql"; commit "$d" other-comment
expect "a marker with another comment fails" 1 "$d" base "000001_a.up.sql is changed, but it has merged"
printf -- '-- lock-ok(dml): one row\nUPDATE t SET x = 1;\n' > "$d/server/migrations/000001_a.up.sql"; commit "$d" removed-line
expect "a marker with a removed statement fails" 1 "$d" base "000001_a.up.sql is changed, but it has merged"

# 7b. Renumbering or removing a merged migration fails.
d="$(repo)"; mig "$d" 000001 a; mig "$d" 000002 b; commit "$d" base
git -C "$d" branch base
git -C "$d" mv server/migrations/000002_b.up.sql "server/migrations/${T1}_b.up.sql"
git -C "$d" mv server/migrations/000002_b.down.sql "server/migrations/${T1}_b.down.sql"; commit "$d" renumber
expect "renumbering a merged migration fails" 1 "$d" base "000002_b.up.sql is removed or renamed"

# 8. A migration baseline replaces the chain up to its version (RFC-053).
d="$(repo)"; mig "$d" 000001 a; mig "$d" 000005 b; mig "$d" 000009 c; commit "$d" base
git -C "$d" branch base
git -C "$d" rm -q server/migrations/00000[159]_*; mig "$d" 000009 baseline; mig "$d" "$T1" after; commit "$d" squash
expect "baseline replacing the chain passes" 0 "$d" base

# 9. A baseline that leaves older migrations in the tree removes a merged one.
d="$(repo)"; mig "$d" 000001 a; mig "$d" 000005 b; commit "$d" base
git -C "$d" branch base
git -C "$d" rm -q server/migrations/000005_*; mig "$d" 000005 baseline; commit "$d" partial
expect "baseline above an older migration fails" 1 "$d" base "000005_b.up.sql is removed or renamed"

# 10. A push to develop that skipped the queue: the base is develop before the
# push; a lower version is fine now, a duplicate is not.
d="$(repo)"; mig "$d" 000005 b; commit "$d" base
git -C "$d" checkout -q -b feature; mig "$d" "$T3" late; commit "$d" "feature"
git -C "$d" checkout -q main; mig "$d" "$T2" ahead; commit "$d" "develop moved on"
git -C "$d" branch before-push
git -C "$d" merge -q --no-ff -m "direct merge" feature
expect "direct merge below develop's highest passes" 0 "$d" before-push
d="$(repo)"; mig "$d" 000005 b; commit "$d" base
git -C "$d" checkout -q -b feature; mig "$d" 000008 mine; commit "$d" "feature"
git -C "$d" checkout -q main; mig "$d" 000008 ahead; commit "$d" "develop moved on"
git -C "$d" branch before-push
git -C "$d" merge -q --no-ff -m "direct merge" feature
expect "direct merge with a duplicate version fails" 1 "$d" before-push "used more than once"

# 11. pull_request: develop gained migrations after the tested merge was made.
# The base is the merge's first parent, the live base is develop as it is now.
# pr_merge <repo>: branch pr merged into main (HEAD detached), then main moves on.
pr_merge() {
  git -C "$1" checkout -q --detach main
  git -C "$1" merge -q --no-ff -m "test merge" pr
  git -C "$1" tag -f run >/dev/null
  git -C "$1" checkout -q main
}
new_pr() { d="$(repo)"; mig "$d" 000001 a; mig "$d" "$T3" b; commit "$d" base; git -C "$d" checkout -q -b pr; }

new_pr; mig "$d" "$T1" mine; commit "$d" pr; pr_merge "$d"
mig "$d" "$T2" landed; commit "$d" "develop moved on"; git -C "$d" checkout -q run
expect "comparing the fixed merge with the live base is the false failure" 1 "$d" main "${T2}_landed.up.sql is removed or renamed"
MODE=warning LIVE=main expect "develop gained a migration after the merge commit: passes" 0 "$d" 'HEAD^1' "migration versions OK"

new_pr; mig "$d" "$T2" mine; commit "$d" pr; pr_merge "$d"
mig "$d" "$T2" landed; commit "$d" "develop took the version"; git -C "$d" checkout -q run
MODE=warning LIVE=main expect "a version develop took after the merge commit is reported" 0 "$d" 'HEAD^1' "::warning::migration version $T2 is used more than once: ${T2}_landed ${T2}_mine"
LIVE=main expect "error mode: a version the live base took fails" 1 "$d" 'HEAD^1' "::error::migration version $T2"

for change in delete rename edit; do
  new_pr
  case "$change" in
    delete) git -C "$d" rm -q "server/migrations/${T3}_b.up.sql"; want="removed or renamed" ;;
    rename) git -C "$d" mv "server/migrations/${T3}_b.up.sql" "server/migrations/${T1}_b.up.sql"; want="removed or renamed" ;;
    edit)   echo "SELECT 1;" >> "$d/server/migrations/${T3}_b.up.sql"; want="changed" ;;
  esac
  commit "$d" "pr: $change"; pr_merge "$d"
  mig "$d" "$T2" landed; commit "$d" "develop moved on"; git -C "$d" checkout -q run
  MODE=warning LIVE=main expect "pull_request: $change of a merged migration still fails" 1 "$d" 'HEAD^1' "${T3}_b.up.sql is $want, but it has merged"
done

# A baseline removes files the live base still has: not a duplicate.
d="$(repo)"; mig "$d" 000001 a; mig "$d" 000009 c; commit "$d" base; git -C "$d" checkout -q -b pr
git -C "$d" rm -q server/migrations/00000[19]_*; mig "$d" 000009 baseline; commit "$d" squash; pr_merge "$d"; git -C "$d" checkout -q run
MODE=warning LIVE=main expect "baseline with an unchanged live base passes" 0 "$d" 'HEAD^1'
MODE=warning LIVE=gone expect "a live base that is not in the clone fails" 1 "$d" 'HEAD^1' "is not in this clone"

echo "$pass passed, $failed failed"
[[ "$failed" -eq 0 ]]
