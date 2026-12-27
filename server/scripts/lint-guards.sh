#!/usr/bin/env bash
# lint-guards.sh: the guards that read the source and need no generated file,
# no database and no running service, so they can run before a push
# (`make lint-guards`, part of `make lint-ci`). CI runs all of them, and the
# ones left out here, in "API static checks" and the unit tests.
#
#   tools/lint   every package, without openapicontract
#   tests/unit   every test in a file that reads files or parses source
#
# Both are found by what they do, so a new guard needs no change here. A guard
# that reads a generated file is named in the output with the way to run it.
set -uo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off
GENERATED='swagger\.(yaml|json)|openapi/routes\.txt|api-route-permissions|authz-matrix|api\.types'
fail=0

echo "Running the source guards (tools/lint, tests/unit)..."
echo "  left out: tools/lint/openapicontract, it reads the generated OpenAPI spec (run: bash scripts/check-openapi.sh)"
pkgs=$(go list ./tools/lint/... | grep -v '/openapicontract$')
[ -n "$pkgs" ] || { echo "lint-guards: no package found in tools/lint"; exit 1; }
# shellcheck disable=SC2086
go test -count=1 $pkgs || fail=1

files=$(grep -lE 'os\.ReadDir|os\.ReadFile|filepath\.Walk|WalkDir|parser\.Parse(File|Dir)' tests/unit/*_test.go)
tests=
for f in $files; do
  if grep -qE "$GENERATED" "$f"; then
    echo "  left out: $f, it reads a generated file (run: make contract && go test ./tests/unit)"
    continue
  fi
  tests="$tests $(grep -oE '^func Test[A-Za-z0-9_]+' "$f" | sed 's/^func //' | tr '\n' ' ')"
done
run=$(printf '%s\n' $tests | sort -u | paste -sd'|' -)
[ -n "$run" ] || { echo "lint-guards: no guard found in tests/unit"; exit 1; }
go test -count=1 -run "^($run)\$" ./tests/unit || fail=1
exit "$fail"
