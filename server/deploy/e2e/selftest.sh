#!/usr/bin/env bash
# selftest.sh: the first-day test's own checks, without Docker (seconds).
#
#   1. firstday_test.py: the install block transform and the Add sensor
#      command checks, on snippets rendered from this tree.
#   2. A deliberate break must fail the test: a test-only copy of the sensor
#      templates with a template variable renamed (.PairingCode) cannot be
#      rendered, and a copy with the pairing variable's name changed in the
#      command (SENSOR_PAIRING_CODE) renders but is refused by the command
#      check the first-day run applies before pasting the command on host B.
#
# Run from anywhere; needs Go (server/go.mod) and python3.
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd -P)"
e2e="$root/server/deploy/e2e"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail() { echo "selftest: FAIL: $*" >&2; exit 1; }

render() { # render <templates dir> <out dir>
	(cd "$root/server" && GOWORK=off go run ./cmd/render-snippets -out "$2" -version v1.2.3 \
		-generated-at 2026-01-01T00:00:00Z -templates "$1" -deploy deploy -ca cmd/render-snippets/example-ca.pem -i18n "")
}

cd "$root/server"
GOWORK=off go build -o "$tmp/render-snippets" ./cmd/render-snippets
render configs/sensor-products "$tmp/good"
SNIPPETS="$tmp/good" python3 -I "$e2e/firstday_test.py" -v 2>&1 | tail -n 25
[ "${PIPESTATUS[0]}" -eq 0 ] || fail "firstday_test.py"

# 2a. A renamed template variable: the release cannot render its snippets
# (and the console could not render the command), so the test stops there.
cp -R configs/sensor-products "$tmp/broken-var"
sed -i 's/\.PairingCode\b/.PairingCodeRenamed/g' "$tmp/broken-var/sensor/docker.tmpl"
grep -q 'PairingCodeRenamed' "$tmp/broken-var/sensor/docker.tmpl" || fail "the template has no .PairingCode to rename"
if render "$tmp/broken-var" "$tmp/out-var" >"$tmp/var.log" 2>&1; then
	fail "a renamed template variable still rendered"
fi
# The handler answers the console a generic error (no template detail leaks);
# the same tree rendered above, so the renamed variable is the cause.
grep -Eq 'PairingCodeRenamed|rendering the install commands failed' "$tmp/var.log" ||
	fail "the render failed for another reason: $(tail -n 3 "$tmp/var.log")"
echo "selftest: a renamed template variable fails the render, as it must"

# 2b. A renamed variable in the command: it renders, the first-day check
# refuses it (the sensor would start without its pairing code).
cp -R configs/sensor-products "$tmp/broken-env"
sed -i 's/SENSOR_PAIRING_CODE=/SENSOR_PAIR_CODE=/' "$tmp/broken-env/sensor/docker.tmpl"
render "$tmp/broken-env" "$tmp/out-env" >/dev/null
for v in console private-ca; do
	f="$tmp/out-env/sensor/$v/internal/docker.sh"
	ca=""
	[ "$v" = private-ca ] && ca=--ca
	if python3 -I "$e2e/firstday.py" check-command "$f" --code ABCD-2345 --private $ca 2>"$tmp/env.log"; then
		fail "the command check accepted $v/internal/docker.sh without SENSOR_PAIRING_CODE"
	fi
	grep -q 'SENSOR_PAIRING_CODE' "$tmp/env.log" || fail "the check refused $v for another reason: $(cat "$tmp/env.log")"
done
echo "selftest: a renamed command variable fails the command check, as it must"

# 2c. The same command check accepts the unbroken commands it is applied to.
python3 -I "$e2e/firstday.py" check-command "$tmp/good/sensor/console/internal/docker.sh" --code ABCD-2345 --private
python3 -I "$e2e/firstday.py" check-command "$tmp/good/sensor/private-ca/internal/docker.sh" --code ABCD-2345 --private --ca
# 3. The tag's wait for signatures (wait-signed.sh) with a stub verifier: it
# succeeds once the third check passes, and gives up at its bound.
(
	# shellcheck source=wait-signed.sh
	. "$e2e/wait-signed.sh"
	: >"$tmp/calls"
	verify_one() { # migrations is signed on the third round, the others at once
		[[ "$1" != *"/migrations:"* ]] && return 0
		echo x >>"$tmp/calls"
		[[ "$(wc -l <"$tmp/calls")" -ge 3 ]]
	}
	out="$(wait_signed v1.2.3 "openctem-server migrations" 0 100)" || fail "wait_signed did not return once the third check passed"
	[[ "$(wc -l <"$tmp/calls")" -eq 3 ]] || fail "wait_signed checked migrations $(wc -l <"$tmp/calls") times, not 3"
	verify_one() { [[ "$1" != *"/migrations:"* ]]; }
	if out="$(wait_signed v1.2.3 "openctem-server migrations" 0 0 2>&1)"; then
		fail "wait_signed passed with an image that never verifies"
	fi
	grep -q 'still not signed.*: migrations' <<<"$out" || fail "the failure does not name the unsigned image: $out"
	grep -q 'openctem-server' <<<"${out#*still not signed}" && fail "the failure names a signed image"
	exit 0
) || fail "wait-signed.sh"
echo "selftest: the wait for signatures returns when they appear and fails at its bound, as it must"

echo "selftest: passed"
