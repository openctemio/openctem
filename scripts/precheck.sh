#!/usr/bin/env bash
# precheck.sh [--verify]: run before a push (`make precheck`).
#
# 1. Sync with the branch its pull request targets (BASE, else the open PR's
#    base, else origin/develop). A branch not pushed yet is rebased onto it.
#    A branch already on the remote is merged with it ONLY when the two
#    conflict: a clean "merge develop" commit re-runs the whole CI for nothing
#    (the merge queue tests every PR on top of the newest develop anyway), and
#    89 of 164 such commits on 2026-10-23..25 had no conflict. The i18n
#    catalog merge driver is set up first. A conflict that the merge cannot
#    resolve stops here: resolve it locally, never in the pull request.
#    It then warns about other open pull requests that touch the same files.
# 2. Checks: what CI's lint and static gates check, for the components the
#    branch changes. API: gofmt, go vet, staticcheck, golangci-lint on new
#    code and the guards that read the source (`make -C server
#    lint-ci`). Web: prettier, eslint on changed files, tsc, the separator
#    gate, sorted message catalogs and the static gate tests (repo-wide
#    ratchet/guard vitest files that scan source and
#    dictionaries, e.g. a new audit action without a label; they ran only in
#    CI's "Web tests" before). A server change runs the audit-action-labels
#    test too, since a new audit action there needs its label in the web.
#
# --verify (the pre-push hook): never changes the branch; fails only when the
# branch conflicts with its base (pushed or not), and tells you to run
# `make precheck`. A branch that is merely behind but merges cleanly passes.
#
# PRECHECK_REMOTE=<ssh alias of a build host>: step 2 runs there on the
# committed HEAD (scripts/precheck-remote.sh); step 1 stays here. When the
# build host cannot run them, the same checks run here instead.
# PRECHECK_LOCAL_LOCK=<file>: when the checks run on this machine, hold an
# flock on this file meanwhile (a host that allows several pushes at once
# runs at most one local lint at a time).
# --checks (used on the build host): step 2 only, against BASE, on HEAD.
set -euo pipefail
top=$(git rev-parse --show-toplevel)
cd "$top"
verify=0 checks_only=0
[ "${1:-}" = "--verify" ] && verify=1
[ "${1:-}" = "--checks" ] && checks_only=1
branch=$(git rev-parse --abbrev-ref HEAD)
repo=${REPO:-openctemio/openctem}

if [ "$checks_only" = 1 ]; then
  base=${BASE:?--checks needs BASE}
else

if [ -z "${BASE:-}" ] && command -v gh >/dev/null 2>&1; then
  prbase=$(gh pr view "$branch" -R "$repo" --json baseRefName,state -q 'select(.state=="OPEN")|.baseRefName' 2>/dev/null || true)
  [ -n "$prbase" ] && BASE="origin/$prbase"
fi
base=${BASE:-origin/develop}
git fetch -q origin "${base#origin/}"

git config merge.i18n-json.name >/dev/null 2>&1 || {
  git config merge.i18n-json.name "i18n catalogs, merged key by key"
  git config merge.i18n-json.driver "node web/scripts/i18n-json.mjs merge %O %A %B %P"
}

pushed=0
git rev-parse --verify -q "origin/$branch" >/dev/null && pushed=1
need_sync=0
if ! git merge-base --is-ancestor "$base" HEAD; then
  need_sync=1
  # A pushed branch that merges cleanly stays as it is (see 1. above). The
  # merge-tree run writes objects only, never the branch or the work tree.
  if [ "$pushed" = 1 ] && git merge-tree --write-tree HEAD "$base" >/dev/null 2>&1; then
    echo "precheck: $branch is behind $base but merges cleanly; not merging (the merge queue tests it on top of $base)"
    need_sync=0
  # The pre-push check of a branch not pushed yet: `make precheck` rebased it
  # just before, but the checks take long enough that the base often moves
  # again before the push. Refusing then sends the author round the same loop
  # forever; a clean merge is all the queue needs, so only a conflict refuses.
  elif [ "$verify" = 1 ] && git merge-tree --write-tree HEAD "$base" >/dev/null 2>&1; then
    echo "pre-push: $branch is behind $base but merges cleanly; pushing (the merge queue tests it on top of $base)"
    need_sync=0
  fi
fi
if [ "$need_sync" = 1 ]; then
  if [ "$verify" = 1 ]; then
    if [ "$pushed" = 1 ]; then
      echo "pre-push: $branch conflicts with $base. Run: make precheck (it merges, then checks)"
    else
      echo "pre-push: $branch conflicts with $base. Run: make precheck (it rebases, then checks)"
    fi
    exit 1
  fi
  if [ "$pushed" = 1 ]; then
    echo "precheck: $branch conflicts with $base; merging $base into $branch"
    git merge --no-edit "$base" || { git merge --abort; echo "precheck: conflict with $base; resolve it locally (git merge $base), then run make precheck again"; exit 1; }
  else
    echo "precheck: rebasing $branch onto $base"
    git rebase "$base" || { git rebase --abort; echo "precheck: conflict with $base; resolve it locally (git rebase $base), then run make precheck again"; exit 1; }
  fi
  if git diff --name-only "HEAD@{1}" HEAD 2>/dev/null | grep '^web/src/lib/i18n/dictionaries/' >/dev/null; then
    node web/scripts/i18n-json.mjs sort
    git diff --quiet || git commit -qam "chore(i18n): sort catalogs after syncing with ${base#origin/}"
  fi
fi
fi # checks_only

# The branch's own changes are measured from where it left the base. A branch
# that is behind but merges cleanly is checked as it is, so the base's tip
# would count the base's newer commits as the branch's changes.
mb=$(git merge-base "$base" HEAD)
changed=$(git diff --name-only --diff-filter=ACMR "$mb" HEAD)
[ -z "$changed" ] && { echo "precheck: nothing changed against $base"; exit 0; }

# Other open pull requests on the same files: they are the next conflicts.
if [ "$verify" = 0 ] && command -v gh >/dev/null 2>&1; then
  gh pr list -R "$repo" --state open --limit 200 --json number,headRefName,files \
    --jq ".[] | select(.headRefName != \"$branch\") | \"\(.number) \(.files[].path)\"" 2>/dev/null |
    awk 'NR==FNR { mine[$0]=1; next } ($2 in mine) { hit[$1]=hit[$1] " " $2 } END { for (n in hit) print "precheck: open PR #" n " also changes:" hit[n] }' \
      <(printf '%s\n' "$changed") - || true
fi

if [ "$checks_only" = 0 ] && [ -n "${PRECHECK_REMOTE:-}" ]; then
  rc=0
  bash "$top/scripts/precheck-remote.sh" "$base" || rc=$?
  case "$rc" in
    0) echo "precheck: ok (checked on the build host)"; exit 0 ;;
    1) echo "precheck: failed on the build host (fix before pushing)"; exit 1 ;;
    *) echo "precheck: the build host could not run the checks; running them here" ;;
  esac
fi

if [ "$checks_only" = 0 ] && [ -n "${PRECHECK_LOCAL_LOCK:-}" ]; then
  exec {local_lock}>"$PRECHECK_LOCAL_LOCK"
  flock -n "$local_lock" || { echo "precheck: waiting for the local check slot ($PRECHECK_LOCAL_LOCK)"; flock "$local_lock"; }
fi

fail=0

# Every step is its own command with its own status: a subshell group
# `( a; b; c ) || fail=1` runs under no `set -e`, so only c's status counted
# (an eslint killed for lack of memory still ended in "precheck: ok").
step() { # <name> <command...>, run in web/
  local name=$1; shift
  (cd web && "$@") || { echo "precheck: FAILED: $name"; fail=1; }
}

if grep -q '^server/.*\.go$' <<<"$changed"; then
  echo "precheck: api"
  # A gofmt that cannot parse a file exits non-zero: that fails the step too.
  bad=$(printf '%s\n' "$changed" | grep '^server/.*\.go$' | xargs gofmt -l) || { echo "precheck: gofmt failed"; fail=1; }
  [ -n "$bad" ] && { echo "gofmt needed:"; echo "$bad"; fail=1; }
  make -s -C server lint-ci BASE_REF="$mb" || fail=1
fi

if grep -qE '^web/(src/|e2e/|scripts/|package(-lock)?\.json$|tsconfig[^/]*\.json$|next\.config|eslint|\.prettier)' <<<"$changed"; then
  echo "precheck: web"
  if [ ! -d web/node_modules ]; then
    echo "precheck: web/node_modules missing; run: (cd web && npm ci)"; exit 1
  fi
  # tsc needs the generated contract files (never committed).
  if [ ! -f web/src/lib/api/generated/api.types.ts ] || [ ! -f web/src/config/api-route-permissions.json ]; then
    echo "precheck: generating contract files (make generate)"
    make -s generate || fail=1
  fi
  files=$(printf '%s\n' "$changed" | grep -E '^web/src/.*\.(ts|tsx)$' | sed 's#^web/##' || true)
  if [ -n "$files" ]; then
    # shellcheck disable=SC2086
    step prettier npx --no-install prettier --check $files
    # shellcheck disable=SC2086
    step eslint npx --no-install eslint $files
  fi
  step type-check npm run -s type-check
  step separators bash scripts/check-separators.sh "$base"
  step copy node scripts/check-copy.mjs "$base"
  step i18n-sort node scripts/i18n-json.mjs sort --check
  # Static gate tests: vitest files that read source files or dictionaries
  # and render no component (they use readFileSync/readdirSync/globSync and
  # no @testing-library). The folders are scanned, so a new gate is picked up
  # without editing this script; component tests are left to CI.
  gate_tests=$(cd web && grep -lE 'readFileSync|readdirSync|globSync' src/lib/__tests__/*.test.ts src/lib/api/__tests__/*.test.ts src/lib/i18n/__tests__/*.test.ts | xargs grep -LE '@testing-library|renderHook|\brender\(' || true)
  # shellcheck disable=SC2086
  [ -n "$gate_tests" ] && step "gate tests" npx --no-install vitest run $gate_tests
  # Repo-wide ratchets and guards (kit-restyle, silent-disabled-submit,
  # select-trigger-width, a11y, vocabulary, ...): they count the whole tree, so any web
  # change can trip one, even in a file the test does not import. Seconds each.
  # The *-vocabulary.test.ts files in src/lib are left out: they read the
  # dictionaries, so the gate tests above have run them.
  ratchets=$(cd web && find src console \( -name '*-ratchet.test.ts' -o -name '*-guard.test.ts' -o -name 'silent-disabled-submit.test.ts' \
    -o -name '*-vocabulary-guard.test.tsx' -o \( -name '*-vocabulary.test.ts' ! -path 'src/lib/*' \) \) 2>/dev/null | sort || true)
  # shellcheck disable=SC2086
  [ -n "$ratchets" ] && step "ratchet tests" npx --no-install vitest run $ratchets
elif grep -q '^server/' <<<"$changed" && [ -d web/node_modules ]; then
  # A server change may add an audit action: the web needs its label.
  step "audit action labels" npx --no-install vitest run src/lib/api/__tests__/audit-action-labels.test.ts
fi

[ "$fail" = 0 ] && echo "precheck: ok" || { echo "precheck: failed (fix before pushing)"; exit 1; }
