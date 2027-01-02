#!/usr/bin/env bash
# Tests for fragment-labels.py, the operator headings of a release's notes:
# only this release's fragments are looked up, once per commit; a pull request
# that carries several changes never spreads its labels; a hotfix reads its
# picks; and the Release Train computes the result once.
# shellcheck source-path=SCRIPTDIR
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=testlib.sh
source "$HERE/testlib.sh"
SCRIPT="$RELEASE_DIR/fragment-labels.py"
WORKFLOW="$RELEASE_DIR/../../workflows/release-train.yml"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# gh stub: `gh api repos/R/commits/SHA/pulls` prints pulls/SHA.json ("[]" when
# absent), every call is logged, and fail/SHA holds how many calls still fail.
mkdir -p "$tmp/bin" "$tmp/pulls" "$tmp/fail"
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
sha="${2#*/commits/}"; sha="${sha%/pulls}"
echo "$sha" >>"$STUB_DIR/gh.log"
if [[ -f "$STUB_DIR/fail/$sha" ]]; then
  n="$(cat "$STUB_DIR/fail/$sha")"
  if [[ "$n" -gt 0 ]]; then echo $((n - 1)) >"$STUB_DIR/fail/$sha"; echo "HTTP 502" >&2; exit 1; fi
fi
cat "$STUB_DIR/pulls/$sha.json" 2>/dev/null || echo '[]'
STUB
chmod +x "$tmp/bin/gh"
export STUB_DIR="$tmp" PATH="$tmp/bin:$PATH" GH_RETRY_ATTEMPTS=3 GH_RETRY_DELAY=0

w="$tmp/work"
new_repo "$w"
# add FILE CONTENT: write a file of the next commit.
add() { mkdir -p "$(dirname "$w/$1")"; printf '%s\n' "$2" >"$w/$1"; }
frag() { add "server/changelog.d/$1.md" "### Fixed: $1"$'\n\n- x'; }
save() { git -C "$w" add -A && git -C "$w" commit -q -m "$1" && git -C "$w" rev-parse HEAD; }
# pr SHA NUMBER LABEL...: the pull request GitHub names for that commit.
pr() {
  local sha="$1" n="$2" l="" x
  shift 2
  for x in "$@"; do l="$l${l:+,}{\"name\":\"$x\"}"; done
  printf '[{"number":%s,"labels":[%s]}]\n' "$n" "$l" >"$tmp/pulls/$sha.json"
}
labels() { # [args...]: run the script; sets $json, $rc, $calls
  : >"$tmp/gh.log"
  json="$(python3 "$SCRIPT" --repo-dir "$w" --github-repo o/r "$@" 2>"$tmp/err")"
  rc=$?
  calls="$(wc -l <"$tmp/gh.log" | tr -d ' ')"
}
# of FRAGMENT: its labels in $json, space-separated ("" when it has none).
of() { python3 -c 'import json,sys; print(" ".join(json.loads(sys.argv[1] or "{}").get(sys.argv[2] + ".md", [])))' "$json" "$1"; }

frag released; save "chore: init" >/dev/null
git -C "$w" tag v0.1.0

# --- one lookup per commit, only this release's fragments ----------------------
frag a; frag b; s1="$(save "feat: a and b")"
frag c; s2="$(save "feat: c")"
pr "$s1" 1 notes:api-contract
pr "$s2" 2 notes:identity other
labels --since v0.1.0
assert_eq "exit 0 ($(cat "$tmp/err"))" 0 "$rc"
assert_eq "3 fragments in 2 commits are 2 lookups" 2 "$calls"
assert_not_contains "a released fragment is not in the result" "released.md" "$json"
assert_eq "a single-fragment pull request keeps its notes: labels only" "notes:identity" "$(of c)"

# --- a lookup is retried ---------------------------------------------------------
echo 1 >"$tmp/fail/$s2"
labels --since v0.1.0
assert_eq "one retry" 3 "$calls"
assert_eq "and the label is there" "notes:identity" "$(of c)"

# --- a joined pull request does not spread its labels ----------------------------
frag d; add server/migrations/000002_x.up.sql "DROP TABLE old_things;"; s3="$(save "feat: d drops a table")"
frag e; add web/src/e.ts "export {}"; s4="$(save "fix: e")"
frag f; frag g; add server/internal/infra/http/routes/r.go "package routes"; s5="$(save "feat: f and g")"
all=(notes:destructive-migration notes:migration notes:api-contract)
pr "$s3" 7 "${all[@]}"; pr "$s4" 7 "${all[@]}"; pr "$s5" 7 "${all[@]}"
labels --since v0.1.0
assert_eq "its commit's own files give the heading" "notes:destructive-migration notes:migration" "$(of d)"
assert_eq "a change without such files gets none" "" "$(of e)"
assert_eq "a commit with two fragments gets none" "" "$(of f)$(of g)"
assert_eq "other pull requests keep theirs" "notes:identity" "$(of c)"

# --- a failed lookup is only a missing heading -----------------------------------
frag h; add server/internal/infra/http/handler/h.go "package handler"; s6="$(save "feat: h")"
frag i; s7="$(save "docs: i")"
pr "$s6" 8; pr "$s7" 8 notes:migration
echo 99 >"$tmp/fail/$s6"
labels --since v0.1.0
assert_eq "a failed lookup is not fatal" 0 "$rc"
assert_eq "it was tried 3 times" 3 "$(grep -c "$s6" "$tmp/gh.log")"
assert_eq "the fragment has no heading" "" "$(of h)"
assert_contains "and is reported" "h.md" "$(cat "$tmp/err")"
# With a lookup missing, how many fragments a pull request carries is unknown:
# its labels are not trusted, the commit's files are.
assert_eq "labels of a pull request of unknown size are not spread" "" "$(of i)"
assert_eq "headings from files stay" "notes:destructive-migration notes:migration" "$(of d)"
rm "$tmp/fail/$s6"

# --- hotfix: the picks, no lookup ------------------------------------------------
git -C "$w" switch -q -c side v0.1.0
frag j; s8="$(save "fix: j")"
add server/internal/infra/http/handler/j.go "package handler"; save "fix: j handler" >/dev/null
git -C "$w" switch -q main
git -C "$w" merge -q --no-ff -m "Merge pull request #9" side
m="$(git -C "$w" rev-parse HEAD)"
pr "$s8" 9 notes:api-contract
labels --since v0.1.0 --picks "$m $s3"
assert_eq "hotfix exits 0 ($(cat "$tmp/err"))" 0 "$rc"
assert_eq "a hotfix needs no lookup" 0 "$calls"
assert_eq "a picked merge of one change is judged by what it brings" "notes:api-contract" "$(of j)"
assert_eq "a picked commit too" "notes:destructive-migration notes:migration" "$(of d)"
assert_not_contains "what is not picked is not listed" "h.md" "$json"

# --- the Release Train computes it once ------------------------------------------
yml="$(cat "$WORKFLOW")"
assert_eq "one call in the workflow" 1 "$(grep -c 'fragment-labels\.py' "$WORKFLOW")"
# shellcheck disable=SC2016  # literal workflow text
{
assert_contains "only since the last release" '--since "$LAST"' "$yml"
assert_contains "handed to the cut job in the artifact" '${{ runner.temp }}/fragment-labels.json' "$yml"
assert_contains "which the cut reads" '--fragment-labels "$RUNNER_TEMP/fragment-labels.json"' "$yml"
}

finish
