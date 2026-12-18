#!/usr/bin/env bash
# Tests for wait-for-release.sh with a gh stub that knows a release after N calls.
# shellcheck source-path=SCRIPTDIR
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=testlib.sh
source "$HERE/testlib.sh"
WAIT="$RELEASE_DIR/wait-for-release.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
# gh release view TAG -R REPO: succeeds from the Nth call on (STUB_AFTER; 0 = never).
n=$(( $(cat "$STUB_DIR/calls" 2>/dev/null || echo 0) + 1 ))
echo "$n" >"$STUB_DIR/calls"
[[ "$1 $2" == "release view" ]] || exit 1
if [[ "$STUB_AFTER" -gt 0 && "$n" -ge "$STUB_AFTER" ]]; then echo '{}'; exit 0; fi
echo "release not found" >&2
exit 1
STUB
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" STUB_DIR="$tmp"

echo 0 >"$tmp/calls"; export STUB_AFTER=1; out="$(bash "$WAIT" v1.0.0 --repo o/r --interval 0 2>&1)"; rc=$?
assert_eq "present at once: exit 0" 0 "$rc"
assert_eq "present at once: one call" 1 "$(cat "$tmp/calls")"

echo 0 >"$tmp/calls"; export STUB_AFTER=4; out="$(bash "$WAIT" v1.0.0 --repo o/r --interval 0 --timeout 10 2>&1)"; rc=$?
assert_eq "appears on the 4th poll: exit 0" 0 "$rc"
assert_eq "appears on the 4th poll: four calls" 4 "$(cat "$tmp/calls")"
assert_contains "appears on the 4th poll: says it waited" "not there yet" "$out"

echo 0 >"$tmp/calls"; export STUB_AFTER=0; out="$(bash "$WAIT" v1.0.0 --repo o/r --interval 1 --timeout 2 2>&1)"; rc=$?
assert_eq "never appears: exit 1" 1 "$rc"
assert_contains "never appears: says why" "did not appear in o/r within 2s" "$out"
assert_contains "never appears: gh's last answer" "release not found" "$out"
assert_eq "never appears: bounded polls" 3 "$(cat "$tmp/calls")"

assert_rc "no tag: usage error" 2 bash "$WAIT"
assert_rc "no repo: usage error" 2 env -u GITHUB_REPOSITORY bash "$WAIT" v1.0.0
finish
