#!/usr/bin/env bash
# web-tree-tests.sh [web folder]: the vitest files that read the source tree as
# a whole, one per line. Any web change can fail one of them, even in a file
# the test does not import, so precheck.sh runs them all before a push.
#
# They are found by what they do, not by their name or folder:
#   1. the test lists folders or runs a command (git ls-files, grep);
#   2. or it uses a helper or script that does;
#   3. or it reads source files by name and renders nothing, in the folders of
#      the static gates (src/lib);
#   4. or its name says it is a ratchet, a guard or a vocabulary check.
# Self-test: .github/scripts/precheck.test.sh.
set -euo pipefail
cd "${1:-$(dirname "$0")/../web}"

lists='\b(readdir|readdirSync|opendir|opendirSync|globSync|globbySync)\b|import\.meta\.glob|fs\.glob\b|child_process|from .(fast-glob|glob|globby|tinyglobby).'
roots=()
for d in src console scripts; do [ -d "$d" ] && roots+=("$d"); done
code() { find "${roots[@]}" \( -name node_modules -o -name .next \) -prune -o -type f "$@" -print; }

tests=$(code \( -name '*.test.ts' -o -name '*.test.tsx' \))
[ -n "$tests" ] || exit 0
# No match is not an error here (the caller refuses an empty list).
have() { tr '\n' '\0' | xargs -0 -r grep -lE "$1" || true; }

helpers=$(code \( -name '*.ts' -o -name '*.tsx' -o -name '*.mjs' -o -name '*.js' \) ! -name '*.test.*' | have "$lists" |
  sed -E 's#.*/##; s#\.[a-z]+$##; s#[.]#\\.#g' | sort -u | paste -sd '|')
{
  have "$lists" <<<"$tests"
  [ -z "$helpers" ] || have "/($helpers)(\.[a-z]+)?['\"\`]" <<<"$tests"
  { grep -E '^src/lib/(api/|i18n/)?__tests__/[^/]*\.test\.ts$' <<<"$tests" || true; } | have 'readFileSync' |
    { tr '\n' '\0' | xargs -0 -r grep -LE '@testing-library|renderHook|\brender\(' || true; }
  grep -E '(-ratchet|-guard|-vocabulary|/silent-disabled-submit)\.test\.ts$' <<<"$tests" || true
} | sed '/^$/d' | sort -u
