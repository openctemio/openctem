#!/usr/bin/env bash
# Tests for check-migrations.sh (the destructive check), and one rule for all
# gate scripts. Run: bash server/scripts/check-migrations.test.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
pass=0 failed=0
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
result() { # result <name> <0 when right>
  if [ "$2" -eq 0 ]; then echo "ok:   $1"; pass=$((pass + 1)); else echo "FAIL: $1"; failed=$((failed + 1)); fi
}
# expect <name> <want rc> <text in the output> <sql>
expect() {
  local out rc=0
  printf '%s\n' "$4" > "$work/20260101000000_t.up.sql"
  out="$(MIGCHECK_BIN=true bash server/scripts/check-migrations.sh "$work/20260101000000_t.up.sql" 2>&1)" || rc=$?
  if [ "$rc" -eq "$2" ] && [[ "$out" == *"$3"* ]]; then result "$1" 0; else echo "$out" | sed -n 1,5p; result "$1" 1; fi
}

long="/* $(seq -s ' ' 1 60000) */" # about 350 KB inside one statement
expect "an additive change passes"        0 "no destructive"   "ALTER TABLE a ADD COLUMN b text; $long"
expect "a rename"                         1 "RENAME"           "ALTER TABLE a RENAME TO b;"
expect "a rename in a long statement"     1 "RENAME"           "ALTER TABLE a RENAME TO b $long;"
expect "a type change"                    1 "TYPE"             "ALTER TABLE a ALTER COLUMN b TYPE text;"
expect "SET NOT NULL"                     1 "SET NOT NULL"     "ALTER TABLE a ALTER COLUMN b SET NOT NULL;"
expect "NOT NULL without a default, long" 1 "without DEFAULT"  "ALTER TABLE a ADD COLUMN b text NOT NULL $long;"
expect "NOT NULL with a default, long"    0 "no destructive"   "ALTER TABLE a ADD COLUMN b text NOT NULL DEFAULT '' $long;"

# A gate must not miss a match: grep -q closes the pipe while the writer is
# still writing, and pipefail turns the match into "no match". Read to the end
# (grep >/dev/null) or from a string (<<<).
early="$(git ls-files .github/scripts server/scripts scripts web/scripts | grep -E '/(check-|precheck|released-|scope|changed)[^/]*\.sh$' | grep -v 'test\.sh$' |
  xargs grep -l pipefail | xargs grep -nE "\|[[:space:]]*grep -[a-zA-Z]*q" || true)"
[ -z "$early" ] || echo "$early"
result "no gate script stops reading early" "$([ -z "$early" ] && echo 0 || echo 1)"

echo "$pass passed, $failed failed"
[ "$failed" -eq 0 ]
