#!/usr/bin/env bash
# wait-signed.sh: wait until every image a release installs verifies with
# cosign, the check the installer makes (server/deploy/lib/common.sh).
#
# docker-publish.yml publishes the images of a tag and signs them a few minutes
# later, in parallel with release.yml, so a first-day run that starts the
# documented install right after the images appear can meet an unsigned image
# ("signature does not verify"). On a tag the first-day job waits here first.
#
#   wait-signed.sh --version vX.Y.Z [--images "a b c"] [--interval 30] [--limit 2400]
#
# Polls every --interval seconds for at most --limit seconds in total, prints
# which images are still unsigned, and exits 1 with a clear message at the limit.
# Sourced (by selftest.sh) it only defines wait_signed; verify_one can then be
# replaced by a stub.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
oc_prog="wait-signed"
# shellcheck source=../lib/common.sh
. "$here/../lib/common.sh"

# The images the release installs by default (docker-compose.yml, no sensor).
DEFAULT_IMAGES="openctem-server openctem-web openctem-console openctem-gateway migrations"

# verify_one <ref> <identity>: succeeds when the signature verifies.
verify_one() { cosign_verify "$1" "$2" >/dev/null; }

# wait_signed <version> <images> <interval s> <limit s>
wait_signed() {
	local version="$1" images="$2" interval="$3" limit="$4" start now img ref id unsigned n=0
	start="$(date +%s)"
	while :; do
		n=$((n + 1))
		unsigned=""
		for img in $images; do
			ref="${OC_RELEASE_REPO}${img}:${version}"
			id="$(signing_identity "$ref")"
			[[ -n "$id" ]] || { echo "wait-signed: no signing identity for $ref" >&2; return 2; }
			verify_one "$ref" "$id" 2>/dev/null || unsigned="$unsigned $img"
		done
		if [[ -z "$unsigned" ]]; then
			echo "wait-signed: every image of $version is signed ($images)"
			return 0
		fi
		now="$(date +%s)"
		if ((now - start + interval >= limit)); then
			echo "::error::images of $version still not signed after $((now - start))s (limit ${limit}s):$unsigned. docker-publish.yml signs them; check its run for this tag." >&2
			return 1
		fi
		echo "wait-signed: not yet signed:$unsigned (check $n, next in ${interval}s)"
		sleep "$interval"
	done
}

main() {
	local version="" images="$DEFAULT_IMAGES" interval=30 limit=2400
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--version) version="$2"; shift ;;
		--images) images="$2"; shift ;;
		--interval) interval="$2"; shift ;;
		--limit) limit="$2"; shift ;;
		*) echo "wait-signed: unknown option $1" >&2; return 2 ;;
		esac
		shift
	done
	[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "wait-signed: --version vX.Y.Z" >&2; return 2; }
	[[ "$interval" =~ ^[0-9]+$ && "$limit" =~ ^[0-9]+$ ]] || { echo "wait-signed: --interval and --limit are seconds" >&2; return 2; }
	wait_signed "$version" "$images" "$interval" "$limit"
}

[[ "${BASH_SOURCE[0]}" != "$0" ]] || main "$@"
