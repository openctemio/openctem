#!/usr/bin/env bash
# tenable-connector.sh: give the installation's own Tenable.sc connector to the
# organization chosen in the admin console (platform sensors).
#
#   ./tenable-connector.sh
#
# The connector's identity belongs to the organization it enrolled in. After
# the choice changes, this registers a new single-use enrollment token for the
# chosen organization, removes the connector's old identity and starts it
# again. It takes no organization name: the choice is the one made in the
# console. It changes nothing when the connector already serves that
# organization, or when none is chosen.
set -euo pipefail
umask 077

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dc() { (cd "$here" && docker compose "$@"); }
say() { printf 'tenable-connector: %s\n' "$*" >&2; }
die() {
	say "$*"
	exit 1
}

case "${1:-}" in
"") ;;
-h | --help)
	sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
	exit 0
	;;
*) die "takes no argument: choose the organization in the admin console, platform sensors" ;;
esac

[[ -f "$here/.env" ]] || die "no .env here: run ./install.sh first"
dc config --services 2>/dev/null | grep -x tenable-connector >/dev/null ||
	die "this installation does not run the Tenable.sc connector (./install.sh --tenable-connector adds it)"

base62() { # base62 <length>: letters and digits from the system CSPRNG
	local out=""
	while ((${#out} < $1)); do
		out+="$(head -c 256 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
	done
	printf '%s' "${out:0:$1}"
}

# The token goes to compose through the environment, which wins over .env, and
# into .env only once the platform registered it.
token="octe_$(base62 49)"
reg="$(TENABLE_CONNECTOR_ENROLLMENT_TOKEN="$token" dc run --rm -T tenable-connector-enrollment 2>&1 >/dev/null)" || {
	printf '%s\n' "$reg" >&2
	die "the enrollment step failed; nothing changed"
}
printf '%s\n' "$reg" >&2
[[ "$reg" == *"registered the installer's"* ]] || {
	say "nothing changed"
	exit 0
}

tmp="$(mktemp "$here/.env.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
grep -v '^TENABLE_CONNECTOR_ENROLLMENT_TOKEN=' "$here/.env" >"$tmp" || true
printf 'TENABLE_CONNECTOR_ENROLLMENT_TOKEN=%s\n' "$token" >>"$tmp"
cat "$tmp" >"$here/.env"

project="$(dc config 2>/dev/null | sed -n 's/^name: //p' | sed -n '1p')"
[[ -n "$project" ]] || die "cannot tell the compose project's name"
dc rm -sf tenable-connector >/dev/null
volume="$(docker volume ls -q --filter "label=com.docker.compose.project=$project" \
	--filter "label=com.docker.compose.volume=tenable-connector-data")"
if [[ -n "$volume" ]]; then
	docker volume rm "$volume" >/dev/null
fi
dc up -d tenable-connector >/dev/null
say "started again for the chosen organization; see: docker compose logs tenable-connector"
