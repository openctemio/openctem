#!/usr/bin/env bash
# run.sh: the first-day path of the public docs as a test (research 548 P1).
#
# Two "hosts" (fresh Ubuntu 24.04 containers, each running its OWN Docker
# daemon: Docker-in-Docker; no Docker socket is mounted anywhere, the stack
# never touches the daemon this script talks to) on a private network of their
# own. Then exactly what a new user does with the docs:
#
#   host A  the documented one-command install block (docs snippet
#           install/one-command.sh), unattended flags appended to ./install.sh
#   API     the first platform administrator (bootstrap-admin through the
#           installer's --credentials-file; the setup link replaces it later),
#           the console sign-in with its authenticator enrolment, elevation,
#           the first organization and its owner, the owner's password and
#           authenticator, scope, the Add sensor command (rendered by the API)
#           The console port stays on host A's loopback, as installed; the
#           test opens https://localhost:8443 through a forward to it, like
#           the SSH tunnel the installer's summary prints
#   host B  that command, as pasted; approve through the API (lookup, pick
#           the fingerprint the host printed, step-up code), trust
#   scan    a Web scan of a synthetic HTTP server on host B's network
#   host C  the one-line install command, once on each of Docker's two image
#           stores, up to the approved sensor online
#   kit     the recovery kit the installer wrote: every key on host A is
#           deleted and restored from it (recovery.sh); then the administrator
#           signs in with the same authenticator and the sensor comes back
#
# and asserts: install < 5 min, sensor online < 3 min, the run completed or
# partial with only the expected skip reasons, at least one asset. Timings go
# to first-day-<ref>.json.
#
# Usage:
#   run.sh --mode local   --dist DIR --version vX.Y.Z --out FILE   # a bundle built here
#   run.sh --mode release --version vX.Y.Z --out FILE              # a published release
#
#   --dist DIR      local mode: holds openctem-compose-<v>.tar.gz and
#                   docs-snippets-<v>.tar.gz (build-dist.sh compose docs-snippets).
#                   The block downloads them over HTTP from this machine exactly
#                   as it downloads a release; the signature of checksums-sha256.txt
#                   is the one step left out (an unsigned build has none), the
#                   checksum check stays.
#   --version       the release whose images run (local mode: the newest
#                   published release when testing a branch, the tag on a tag)
#   --snippets DIR  release mode: an unpacked docs-snippets archive (default:
#                   downloaded from the release and checked against its signed
#                   checksums)
#   --keep          leave the hosts running (debugging); remove them with
#                   run.sh --cleanup <id>
#
# Accounts, passwords and authenticator secrets are generated per run, kept in
# a 0700 directory that is removed at the end, and masked in GitHub Actions
# logs. Nothing here needs a secret from the caller.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd -P)"
mode="" dist="" version="" out="" snippets="" keep=""
HOST_IMAGE="${E2E_HOST_IMAGE:-ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391}" # ubuntu:24.04
INSTALL_LIMIT="${E2E_INSTALL_LIMIT:-300}" # seconds
ONLINE_LIMIT="${E2E_ONLINE_LIMIT:-180}"   # seconds
# The nightly run scans with the whole template library, every other run with one
# tag of it. Decided here: a scheduled run takes its workflow file from the
# default branch and this script from develop.
[[ "${GITHUB_EVENT_NAME:-}" == schedule ]] && E2E_FULL_TEMPLATES=1

log() { printf '%s e2e: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }

cleanup_id() {
	local id="$1" c
	for c in $(docker ps -aq --filter "label=openctem-e2e=$id"); do docker rm -fv "$c" >/dev/null 2>&1 || :; done
	docker network rm "oce2e-$id-net" >/dev/null 2>&1 || :
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--mode) mode="$2"; shift ;;
	--dist) dist="$2"; shift ;;
	--version) version="$2"; shift ;;
	--out) out="$2"; shift ;;
	--snippets) snippets="$2"; shift ;;
	--keep) keep=1 ;;
	--cleanup) cleanup_id "$2"; exit 0 ;;
	-h | --help) sed -n '2,/^set -euo/{/^#/p}' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown option $1" ;;
	esac
	shift
done
[[ "$mode" == local || "$mode" == release ]] || die "--mode local|release"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--version vX.Y.Z"
[[ -n "$out" ]] || die "--out FILE"
[[ "$mode" == release || -f "$dist/openctem-compose-$version.tar.gz" ]] || die "no openctem-compose-$version.tar.gz in --dist"
[[ "$mode" == release || -f "$dist/docs-snippets-$version.tar.gz" ]] || die "no docs-snippets-$version.tar.gz in --dist"
command -v python3 >/dev/null || die "python3 is required"

id="$(date -u +%H%M%S)-$$"
net="oce2e-$id-net" A="oce2e-$id-a" B="oce2e-$id-b" C="oce2e-$id-c"
work="$(mktemp -d "${TMPDIR:-/tmp}/oce2e.XXXXXX")"
chmod 700 "$work"
srv_pid=""
finish() {
	local rc=$?
	[[ -n "$srv_pid" ]] && kill "$srv_pid" 2>/dev/null
	if [[ $rc -ne 0 ]]; then
		for h in "$A" "$B" "$C"; do
			docker exec "$h" true 2>/dev/null || continue
			log "---- $h: last stack logs ----"
			docker exec "$h" bash -c 'cd /root/install/openctem-compose-* 2>/dev/null && docker compose ps -a && docker compose logs --no-color --tail 40 api 2>&1 | tail -n 60; docker ps -a; docker logs --tail 60 openctem-sensor 2>&1' 2>&1 | sed 's/^/  /' >&2 || :
		done
	fi
	if [[ -n "$keep" ]]; then
		log "kept the hosts: $A $B $C (remove: $0 --cleanup $id); work dir $work"
	else
		cleanup_id "$id"
		rm -rf "$work"
	fi
	exit "$rc"
}
trap finish EXIT
mask() { [[ -n "${GITHUB_ACTIONS:-}" && -n "$1" ]] && printf '::add-mask::%s\n' "$1"; return 0; }
now() { date +%s; }

T0=$(now)
log "hosts: $A, $B, $C on $net"
docker network create --label "openctem-e2e=$id" "$net" >/dev/null
for h in "$A" "$B" "$C"; do
	mem=6g
	[[ "$h" == "$A" ]] || mem=3g
	# Privileged only for the nested daemon of this throwaway host; its
	# /var/lib/docker is an anonymous volume (removed with the container).
	docker run -d --name "$h" --hostname "${h##*-}-host" --label "openctem-e2e=$id" \
		--privileged --memory "$mem" --network "$net" -v /var/lib/docker \
		"$HOST_IMAGE" sleep infinity >/dev/null
	docker cp "$here/host-prep.sh" "$h:/usr/local/bin/host-prep.sh"
done
pids=()
for h in "$A" "$B" "$C"; do docker exec "$h" bash /usr/local/bin/host-prep.sh & pids+=($!); done
for p in "${pids[@]}"; do wait "$p" || die "host preparation failed"; done
ipA="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$A")"
ipB="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$B")"
gw="$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$net")"
T_HOSTS=$(now)
log "host A $ipA, host B $ipB ($((T_HOSTS - T0))s)"

# ---------------------------------------------------------------------------
# The docs snippets: the install block and the commands the docs show.
# ---------------------------------------------------------------------------
snip="$work/snippets"
mkdir -p "$snip"
if [[ "$mode" == local ]]; then
	tar -C "$snip" --strip-components=1 -xzf "$dist/docs-snippets-$version.tar.gz"
	# What a release would attach: the bundle and the checksums the block checks.
	pub="$work/pub"
	mkdir -p "$pub"
	cp "$dist/openctem-compose-$version.tar.gz" "$pub/"
	(cd "$pub" && sha256sum -- *.tar.gz >checksums-sha256.txt)
	port=$((20000 + RANDOM % 20000))
	python3 -m http.server "$port" --bind "$gw" --directory "$pub" >"$work/http.log" 2>&1 &
	srv_pid=$!
	base="http://$gw:$port"
elif [[ -z "$snippets" ]]; then
	u="https://github.com/openctemio/openctem/releases/download/$version"
	(cd "$work" && curl -fsSLO "$u/docs-snippets-$version.tar.gz" -fsSLO "$u/checksums-sha256.txt" &&
		sha256sum --ignore-missing -c checksums-sha256.txt) >&2 || die "the release has no docs snippets that match its checksums"
	tar -C "$snip" --strip-components=1 -xzf "$work/docs-snippets-$version.tar.gz"
	base=""
else
	cp -R "$snippets/." "$snip/"
	base=""
fi
[[ -f "$snip/install/one-command.sh" ]] || die "the docs snippets have no install/one-command.sh"

# The administrators: generated per run.
rnd="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
admin_email="admin-$rnd@example.com"
# The console stays on host A's loopback, as the docs install it. The gateway
# configuration comes with the bundle: a tree's own has the console on
# localhost, a release's since v0.36.2; an earlier release publishes the port
# on host A's address instead (--set works with every release's installer).
console="https://localhost:8443" console_via="$ipA:18443" console_set=""
if [[ "$mode" == release && "$(printf '%s\n' v0.36.1 "$version" | sort -V | tail -n 1)" == v0.36.1 ]]; then
	log "$version has no console on localhost: the console port is published"
	console="https://$ipA:8443" console_via="" console_set=" --set OPENCTEM_ADMIN_BIND=$ipA"
fi
# The images of v0.32.0 to v0.35.1 have no recovery-kit command, so a branch
# tested with them cannot test the kit. Every later release must pass.
kit="/root/recovery-kit.age" kit_pass="/root/recovery-passphrase.txt" kit_args=""
if [[ "$(printf '%s\n' v0.35.1 "$version" | sort -V | tail -n 1)" == "$version" && "$version" != v0.35.1 ]]; then
	docker exec "$A" bash -c "umask 077 && openssl rand -base64 24 >$kit_pass"
	docker cp "$here/recovery.sh" "$A:/root/recovery.sh"
	kit_args=" --recovery-kit-out $kit --recovery-passphrase-file $kit_pass"
else
	log "the images of $version cannot write a recovery kit: it is not tested"
	kit=""
fi
install_args="--yes --host $ipA --admin-email $admin_email --backup-admin-email breakglass-$rnd@example.com --no-sensor --credentials-file /root/first-admin.txt$console_set$kit_args"
python3 "$here/firstday.py" install-script --block "$snip/install/one-command.sh" \
	--mode "$mode" ${base:+--base-url "$base"} --install-args "$install_args" >"$work/install.sh"
docker cp "$work/install.sh" "$A:/root/docs-install.sh"

# ---------------------------------------------------------------------------
# Install on host A, as the docs say.
# ---------------------------------------------------------------------------
log "install (docs block, $mode mode) on host A"
T_INSTALL0=$(now)
docker exec -w /root "$A" bash -c 'mkdir -p install && cd install && bash -e /root/docs-install.sh' </dev/null 2>&1 |
	tee "$work/install.log" | sed -e 's/^/  A| /' >&2
[[ "${PIPESTATUS[0]}" -eq 0 ]] || die "the documented install failed"
T_INSTALL=$(now)
install_s=$((T_INSTALL - T_INSTALL0))
log "install took ${install_s}s"

if [[ -n "$console_via" ]]; then
	# The summary's own words lead to the console.
	if ! grep -qF "ssh -L 8443:127.0.0.1:8443 you@$ipA" "$work/install.log" || ! grep -qF "https://localhost:8443/" "$work/install.log"; then
		die "the installer's summary does not say how to open the console"
	fi
	# What sshd does for that tunnel: a connection from host A itself to its
	# loopback port, for a client elsewhere.
	docker cp "$here/forward.py" "$A:/usr/local/bin/forward.py"
	docker exec -d "$A" python3 /usr/local/bin/forward.py "$ipA" 18443 127.0.0.1 8443
fi

bundle="/root/install/openctem-compose-$version"
docker exec "$A" cat /root/first-admin.txt >"$work/first-admin.txt"
docker exec "$A" rm -f /root/first-admin.txt
docker exec "$A" cat "$bundle/ca/openctem-root-ca.crt" >"$work/ca.crt" 2>/dev/null ||
	docker exec "$A" bash -c "cat $bundle/ca/*.crt" >"$work/ca.crt" || die "no platform CA on host A"
while IFS= read -r s; do mask "$s"; done < <(python3 "$here/firstday.py" secrets --credentials "$work/first-admin.txt")

# A synthetic web target on host B's network (plain HTTP, one page).
docker exec -d "$B" bash -c "mkdir -p /srv/www && printf '<html><head><title>e2e target</title></head><body>first-day test page</body></html>' >/srv/www/index.html && cd /srv/www && exec python3 -m http.server 8080 --bind $ipB"

# ---------------------------------------------------------------------------
# The first day through the API.
# ---------------------------------------------------------------------------
log "first day through the API"
set +e
GITHUB_ACTIONS="${GITHUB_ACTIONS:-}" python3 "$here/firstday.py" run \
	--app "https://$ipA" --console "$console" --console-via "$console_via" --ca "$work/ca.crt" \
	--credentials "$work/first-admin.txt" --admin-email "$admin_email" \
	--host-b "$B" --host-c "$C" --target "http://$ipB:8080" --scope "$ipB/32" \
	--snippets "$snip" --strict-snippets "$([[ "$mode" == release || "${E2E_STRICT_SNIPPETS:-}" == 1 ]] && echo 1 || echo 0)" \
	--host-a "$A" --bundle "$bundle" --kit "$kit" --kit-passphrase "$kit_pass" \
	${E2E_FULL_TEMPLATES:+--full-templates} \
	--online-limit "$ONLINE_LIMIT" --state "$work/run.json"
rc=$?
set -e
T_END=$(now)

python3 - "$work/run.json" "$out" "$version" "$mode" "$install_s" "$INSTALL_LIMIT" \
	"$((T_HOSTS - T0))" "$((T_END - T0))" "$rc" <<'PY'
import json, sys
src, out, version, mode, install_s, install_limit, hosts_s, total_s, rc = sys.argv[1:]
try:
    run = json.load(open(src))
except (OSError, ValueError):
    run = {"steps": {}, "checks": [], "error": "the API journey wrote no result"}
install_ok = int(install_s) < int(install_limit)
checks = [{"name": "install under %ss" % install_limit, "ok": install_ok, "value": int(install_s)}] + run.get("checks", [])
doc = {
    "schema": "openctem.io/first-day/v1",
    "version": version,
    "mode": mode,
    "passed": int(rc) == 0 and install_ok and all(c["ok"] for c in checks),
    "seconds": {"hosts_ready": int(hosts_s), "install": int(install_s), **run.get("steps", {}), "total": int(total_s)},
    "checks": checks,
    "scan": run.get("scan", {}),
    "warnings": run.get("warnings", []),
}
if run.get("error"):
    doc["error"] = run["error"]
json.dump(doc, open(out, "w"), indent=2)
open(out, "a").write("\n")
print(json.dumps(doc, indent=2))
sys.exit(0 if doc["passed"] else 1)
PY
