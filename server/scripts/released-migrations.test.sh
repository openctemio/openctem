#!/usr/bin/env bash
# Tests for released-migrations.sh. Run: bash server/scripts/released-migrations.test.sh
# Builds a throwaway git repository; touches nothing in this one.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/released-migrations.sh"
pass=0 failed=0
check() { if [[ "$2" -eq 0 ]]; then echo "ok:   $1"; pass=$((pass + 1)); else echo "FAIL: $1"; echo "${3:-}"; failed=$((failed + 1)); fi; }

d="$(mktemp -d)"
git -C "$d" init -q -b main
git -C "$d" config user.name t; git -C "$d" config user.email t@example.invalid
mkdir -p "$d/server/migrations" "$d/server/cmd"
mig() { touch "$d/server/migrations/$1_$2.up.sql" "$d/server/migrations/$1_$2.down.sql"; }
commit() { git -C "$d" add -A; git -C "$d" commit -qm "$1"; }

mig 001146 baseline; mig 003419 a; mig 003428 c; commit r1; git -C "$d" tag v0.15.3
git -C "$d" tag v0.15.4
mig 003420 late; commit late # merged after the release, below its last migration
mig 20261027000001 stamp; mkdir -p "$d/server/cmd/openctem-migrate"; touch "$d/server/cmd/openctem-migrate/main.go"; commit runner
git -C "$d" tag v0.16.0 # ships the runner: not listed

out="$(cd "$d" && bash "$script" 2>&1)"
json="$(cat "$d/server/migrations/released.json")"
ok=0; [[ "$json" == *'{"tags": ["v0.15.3", "v0.15.4"], "versions": [1146,3419,3428]}'* && "$json" != *v0.16.0* && "$json" != *3420* ]] || ok=1
check "lists each release's versions, groups equal sets, skips releases with the runner" $ok "$json"

commit released
rc=0; out="$(cd "$d" && bash "$script" --check 2>&1)" || rc=$?
check "check passes on a fresh file" "$rc" "$out"

echo '{}' >"$d/server/migrations/released.json"
rc=0; out="$(cd "$d" && bash "$script" --check 2>&1)" || rc=$?
ok=0; [[ "$rc" -ne 0 && "$out" == *"does not match the release tags"* ]] || ok=1
check "check fails on a stale file" $ok "$out"

# A release whose tag was withdrawn: its recorded entry stays, for the takeover.
hash_of() { printf '%s\n' "$1" | git hash-object --stdin; }
withdraw() { printf '# comment\n\n%s\n' "$1" >"$d/server/migrations/withdrawn-releases.txt"; }
run_here() { rc=0; out="$(cd "$d" && bash "$script" "$@" 2>&1)" || rc=$?; }
listed="$json"
printf '%s\n' "$listed" >"$d/server/migrations/released.json"
git -C "$d" tag -d v0.15.3 >/dev/null

run_here --check
ok=0; [[ "$rc" -ne 0 && "$out" == *"release tag v0.15.3 is missing"* ]] || ok=1
check "check fails and names a missing tag that is not withdrawn" $ok "$out"
run_here
ok=0; [[ "$rc" -ne 0 && "$(cat "$d/server/migrations/released.json")" == "$listed" ]] || ok=1
check "regenerating keeps the file when a tag is missing and not withdrawn" $ok "$out"

withdraw "v0.15.3 $(hash_of 1146,3419,3428)"
run_here --check
check "check passes when the missing tag is withdrawn" "$rc" "$out"
run_here
ok=0; [[ "$rc" -eq 0 && "$(cat "$d/server/migrations/released.json")" == "$listed" ]] || ok=1
check "regenerating keeps the entry of a withdrawn tag" $ok "$out"

git -C "$d" tag v0.15.3 v0.16.0 # the same name on another commit
run_here --check
check "a withdrawn tag that comes back does not change its entry" "$rc" "$out"
git -C "$d" tag -d v0.15.3 >/dev/null

git -C "$d" tag -d v0.15.4 >/dev/null
run_here --check
ok=0; [[ "$rc" -ne 0 && "$out" == *"release tag v0.15.4 is missing"* && "$out" != *"release tag v0.15.3 is missing"* ]] || ok=1
check "a second missing tag still fails beside a withdrawn one" $ok "$out"
withdraw "v0.15.3 $(hash_of 1146,3419,3428)
v0.15.4 $(hash_of 1146,3419,3428)"

printf '%s\n' "${listed/3419,/}" >"$d/server/migrations/released.json"
run_here --check
ok=0; [[ "$rc" -ne 0 && "$out" == *"entry of withdrawn release v0.15.3 was changed"* ]] || ok=1
check "check fails when the entry of a withdrawn tag was changed" $ok "$out"

printf '%s\n' "${listed/\"v0.15.3\", /}" >"$d/server/migrations/released.json"
run_here --check
ok=0; [[ "$rc" -ne 0 && "$out" == *"has no entry for withdrawn release v0.15.3"* ]] || ok=1
check "check fails when the entry of a withdrawn tag is gone" $ok "$out"

git -C "$d" tag -d v0.16.0 >/dev/null
rc=0; out="$(cd "$d" && bash "$script" --check 2>&1)" || rc=$?
ok=0; [[ "$rc" -ne 0 && "$out" == *"no release tags"* ]] || ok=1
check "check fails without tags" $ok "$out"

echo "passed: $pass, failed: $failed"
(( failed == 0 ))
