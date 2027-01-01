#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# Tests for install.sh, setup.sh and lib/common.sh with a stub docker and stub
# host tools (no containers, no network, no real keys).
# Run: bash server/deploy/install.test.sh
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
pass=0 failed=0
# The connector release the compose file runs by default (the docker stub prints it).
CONNECTOR_VERSION="$(sed -nE 's/.*TENABLE_CONNECTOR_VERSION:-(v[0-9.]+)\}.*/\1/p' "$src/docker-compose.tenable-connector.yml")"
export CONNECTOR_VERSION
ok() { echo "ok:   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
check() { # check <description> <command...>
	local fixture_out="${d:-}" d="$1"
	shift
	if "$@"; then ok "$d"; return; fi
	bad "$d"
	# What the last install said, so a failure seen once can be explained.
	if [ -f "$fixture_out/out" ]; then tail -n 15 "$fixture_out/out" | sed 's/^/        /'; fi
}

DIGEST="sha256:$(printf 'a%.0s' $(seq 1 64))"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT

# fixture: a copy of the deploy files next to a stub bin dir; prints the dir.
fixture() {
	local d
	d="$(mktemp -d "$root/f.XXXXXX")"
	mkdir -p "$d/bin" "$d/deploy"
	cp -R "$src/lib" "$src/sensor" "$d/deploy/"
	cp "$src/install.sh" "$src/setup.sh" "$src/.env.example" "$src"/docker-compose*.yml "$d/deploy/"
	cat >"$d/bin/docker" <<'STUB'
#!/usr/bin/env bash
# Every call is logged; compose calls with the COMPOSE_FILE of ./.env.
cf="$(sed -n 's/^COMPOSE_FILE=//p' .env 2>/dev/null | tail -n 1)"
echo "$* [COMPOSE_FILE=$cf]" >>"$STUB_LOG"
case "$*" in "compose run"* | "compose up"*)
	[ -z "${STUB_WANT_DIR:-}" ] || [ -d "$STUB_WANT_DIR" ] || : >"$STUB_WANT_DIR.late" ;;
esac
digest="$STUB_DIGEST"
case "$1" in
version) echo "${STUB_ENGINE:-27.3.1}" ;;
info) echo "$STUB_ROOT" ;;
ps)
	case "$*" in
	*working_dir*) [ -n "${STUB_PS_DIR:-}" ] && echo "$STUB_PS_DIR" ;;
	*config_files*) [ -n "${STUB_PS_FILES:-}" ] && echo "$STUB_PS_FILES" ;;
	*) [ -n "${STUB_PS_DIR:-}" ] && echo 0123456789ab ;;
	esac
	case "$*" in
	*--format*) ;;
	*) [ -z "${STUB_MANY:-}" ] || exec seq -f '%012g' 1 200000 ;;
	esac
	exit 0 ;;
network)
	[ -n "${STUB_SUBNET:-}" ] || exit 0
	case "$*" in *"ls -q"*) echo n1 ;; *) echo "$STUB_SUBNET " ;; esac
	exit 0 ;;
image)
	ref="${*: -1}"
	[ -n "${STUB_MOVED:-}" ] && digest="sha256:$(printf 'b%.0s' $(seq 1 64))"
	echo "${ref%:*}@$digest"
	[ -z "${STUB_LONG_LOG:-}" ] || seq -f 'another@digest%g' 1 200000 ;;
run)
	case "$*" in
	*"--entrypoint /app/recovery-kit "*)
		# The backup key and its proof: a pretend encryption.
		case "$*" in
		*" help"*) [ -n "${STUB_NO_BACKUP_KEY:-}" ] || echo "  recovery-kit backup-key" >&2 ;;
		*" backup-key"*) cat >"$STUB_ROOT/backup-key-stdin"
			printf '# recipient: age1pretend\n-----BEGIN AGE ENCRYPTED FILE-----\nx\n-----END AGE ENCRYPTED FILE-----\n' ;;
		*" seal "*) base64 ;;
		*" unseal"*) sed '1,/END AGE ENCRYPTED FILE/d' | base64 -d ;;
		esac
		exit ;;
	esac
	[ -n "${STUB_BAD_SIG:-}" ] && { echo "no matching signatures" >&2; exit 1; }
	for a in "$@"; do case "$a" in ghcr.io/openctemio/*) ref="$a" ;; esac; done
	printf '[{"critical":{"identity":{"docker-reference":"%s"},"image":{"docker-manifest-digest":"%s"}}}]\n' "$ref" "$digest" ;;
compose)
	shift
	case "$1" in
	version) echo "${STUB_COMPOSE:-2.29.7}" ;;
	config)
		v="$(sed -n 's/^OPENCTEM_VERSION=//p' .env)"
		api="$(sed -n 's/^API_IMAGE=//p' .env)"
		for i in "${api:-ghcr.io/openctemio/openctem-server}" ghcr.io/openctemio/openctem-web ghcr.io/openctemio/openctem-console \
			ghcr.io/openctemio/openctem-gateway ghcr.io/openctemio/migrations; do echo "$i:$v"; done
		echo postgres:17
		echo redis:7-alpine
		case "$cf" in *sensor*) echo ghcr.io/openctemio/sensor:v0.41.0 ;; esac
		case "$cf" in *tenable-connector*) echo ghcr.io/openctemio/connector-tenable:$CONNECTOR_VERSION ;; esac ;;
	pull | up) ;;
	ps)
		case "$*" in
		*gateway*) echo "gateway healthy" ;;
		*sensor*) echo running ;;
		*\ api) [ -n "${STUB_API_RUNNING:-}" ] && echo running ;;
		esac
		exit 0 ;;
	logs)
		echo "Enrolled: shared sensor bundled-sensor"
		[ -z "${STUB_LONG_LOG:-}" ] || seq -f 'a later log line %g' 1 200000 ;;
	restart) ;;
	run)
		case "$*" in
		*check-config*)
			case "${STUB_CHECK:-}" in
			invalid) echo "configuration INVALID: REDIS_PASSWORD too short" >&2; exit 1 ;;
			docker) echo "Error response from daemon: failed to set up container networking: Address already in use" >&2; exit 1 ;;
			esac
			echo "configuration valid: APP_ENV=production AUTH_PROVIDER=local SIGNUP_MODE=disabled" ;;
		*tenable-connector-enrollment*)
			case "${STUB_TCONN:-registered}" in
			registered) echo "connector-token: registered the installer's Tenable.sc connector enrollment token 0190, single use, valid until 2027-01-17T00:00:00Z." >&2 ;;
			noorg) echo "connector-token: no organization yet: create the organization, then run this again" >&2
				echo "connector-token: nothing registered; the installation's Tenable.sc connector stays idle." >&2 ;;
			several) echo "connector-token: this installation has more than one organization and \"This platform\" is for one of them: choose the organization in the admin console, platform sensors" >&2 ;;
			fail) echo "connector-token: database: connection refused" >&2; exit 1 ;;
			esac ;;
		*bootstrap-admin*) echo "Temporary password: TEMPSECRET-0123456789" ;;
		*recovery-kit\ help*)
			[ -n "${STUB_NO_KIT:-}" ] && { echo 'exec: "/app/recovery-kit": stat /app/recovery-kit: no such file or directory' >&2; exit 127; }
			echo "  recovery-kit create  [-host NAME]" >&2 ;;
		*recovery-kit\ create*)
			# The passphrase arrives on stdin, never as an argument.
			cat >"$STUB_ROOT/kit-stdin"
			printf 'age-encryption.org/v1 stub\n'
			echo "recovery kit: 6 files (.env, job signer key)" >&2
			echo "check_code: K7Q2XM" >&2 ;;
		esac ;;
	esac ;;
esac
STUB
	cat >"$d/bin/ss" <<'STUB'
#!/usr/bin/env bash
case "$*" in *":${STUB_BUSY_PORT:-none}"*) echo "LISTEN 0 4096 0.0.0.0:${STUB_BUSY_PORT} 0.0.0.0:*" ;; esac
STUB
	cat >"$d/bin/curl" <<'STUB'
#!/usr/bin/env bash
case "$*" in *-sSI*) printf 'HTTP/2 401\r\ndate: %s\r\n' "$(date -u -R)" ;; *) printf 200 ;; esac
STUB
	printf '#!/usr/bin/env bash\necho "Filesystem 1024-blocks Used Available Capacity Mounted"\necho "/dev/x 1 1 104857600 1%% /"\n' >"$d/bin/df"
	# shellcheck disable=SC2016 # $2 belongs to the stub
	printf '#!/usr/bin/env bash\necho "127.0.0.1 $2"\n' >"$d/bin/getent"
	printf '#!/usr/bin/env bash\necho yes\n' >"$d/bin/timedatectl"
	printf '#!/usr/bin/env bash\nexit 0\n' >"$d/bin/sleep"
	chmod +x "$d/bin/"*
	echo "$d"
}

# run_install <fixture> [args...]: no terminal on stdin; prints rc. The
# Tenable.sc connector is left out unless a test sets
# OPENCTEM_INSTALL_TENABLE_CONNECTOR (its own tests at the end).
run_install() {
	local d="$1"
	shift
	(env PATH="$d/bin:$PATH" STUB_LOG="$d/log" STUB_ROOT="$d" STUB_DIGEST="$DIGEST" \
		OPENCTEM_INSTALL_TENABLE_CONNECTOR="${OPENCTEM_INSTALL_TENABLE_CONNECTOR-no}" \
		bash "$d/deploy/install.sh" "$@" </dev/null >"$d/out" 2>&1) && echo 0 || echo $?
}

# A reader that stops early (grep -q, head, sed q, awk exit) breaks the pipe of
# a writer that is not done, and pipefail turns that into a failure: read to
# the end (grep >/dev/null, sed -n 1p), or end the line with || true. Checked:
# scripts that set pipefail, and the bash libraries they source.
early="$(find "$src/../../deploy" "$src" \( -name '*.sh' -o -name openctem \) -type f ! -name '*test.sh' -print0 |
	xargs -0 grep -lE 'pipefail|^# shellcheck shell=bash' | xargs grep -nE "\|[[:space:]]*(grep -[a-zA-Z]*[qm]|head( |\$)|sed [^|]*/q[;'}]|awk [^|]*exit[;} ])" | grep -v '|| true' || true)"
check "no deploy script has a reader that stops early" [ -z "$early" ]
[ -z "$early" ] || echo "$early"

# A match early in a long output is still a match (the reader must not close
# the pipe on the writer: pipefail would turn that into "no match").
d="$(fixture)"
rc="$(STUB_LONG_LOG=1 OPENCTEM_INSTALL_TENABLE_CONNECTOR=yes run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "long logs: the install finishes" [ "$rc" = 0 ]
check "long logs: the sensor is seen as enrolled" bash -c "! grep -q 'not enrolled yet' '$d/out' && grep -qi 'sensor.*enrolled' '$d/out'"
# The same for what setup.sh prints: only its first paragraph is shown.
d="$(fixture)"
printf '\nseq -f "a later line %%g" 1 200000\n' >>"$d/deploy/setup.sh"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "long setup output: the install goes on after writing .env" bash -c "[ '$rc' = 0 ] && grep -q '^Wrote ' '$d/out' && ! grep -q 'a later line' '$d/out'"
# And for a project with many running containers.
d="$(fixture)"
rc="$(STUB_MANY=1 run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "many running containers: the install finishes" [ "$rc" = 0 ]

full_args=(--yes --host ctem.example.com --version v9.9.9 --admin-email admin@example.com
	--backup-admin-email breakglass@example.com)

# 1. --help and an unknown option.
d="$(fixture)"
check "--help exits 0 with the usage" bash -c "bash '$d/deploy/install.sh' --help >'$d/out' 2>&1 && grep -q -- --credentials-file '$d/out'"
rc="$(run_install "$d" --bogus)"
check "an unknown option fails" [ "$rc" != 0 ]

# 2. No terminal and no host: fails, writes nothing, starts nothing.
rc="$(run_install "$d" --yes --version v9.9.9)"
check "no terminal, no host: fails" [ "$rc" != 0 ]
check "no terminal, no host: names the option" grep -q -- "--host" "$d/out"
check "no terminal, no host: no .env written" [ ! -e "$d/deploy/.env" ]
check "no terminal, no host: nothing started" bash -c "! grep -q 'compose up' '$d/log' 2>/dev/null"

# 3. An administrator without a terminal needs a credentials file, before anything is written.
rc="$(run_install "$d" "${full_args[@]}")"
check "no terminal, admin without --credentials-file: fails" [ "$rc" != 0 ]
check "no terminal, admin: says how" grep -q -- "--credentials-file" "$d/out"
check "no terminal, admin: no .env written" [ ! -e "$d/deploy/.env" ]

# 4. The full non-interactive install.
rm -f "$d/log"
rc="$(run_install "$d" "${full_args[@]}" --credentials-file "$d/first-admin.txt")"
check "full install: exit 0" [ "$rc" = 0 ] || cat "$d/out"
check ".env is mode 0600" [ "$(stat -c %a "$d/deploy/.env")" = 600 ]
check "COMPOSE_FILE recorded with the sensor overlay (DNS name)" grep -qx "COMPOSE_FILE=docker-compose.yml:docker-compose.sensor.yml" "$d/deploy/.env"
check "every compose call saw that COMPOSE_FILE" bash -c "! grep '^compose' '$d/log' | grep -v '^compose version' | grep -v 'COMPOSE_FILE=docker-compose.yml:docker-compose.sensor.yml\]' | grep . >/dev/null"
check "signatures verified before the pull" bash -c "grep -n 'cosign\|^run' '$d/log' | head -n 1 | grep '^[0-9]*:run' >/dev/null && [ \$(grep -n '^run' '$d/log' | tail -n 1 | cut -d: -f1) -lt \$(grep -n '^compose pull' '$d/log' | cut -d: -f1) ]"
check "every release image verified, sensor included" bash -c "[ \$(grep -c '^run .* verify ghcr.io/openctemio/' '$d/log') = 6 ]"
check "the sensor is checked against the sensor release identity" grep -q "verify ghcr.io/openctemio/sensor:v0.41.0 --certificate-identity https://github.com/openctemio/sensor/.github/workflows/docker-publish.yml@refs/tags/v0.41.0" "$d/log"
check "the server image is checked against the openctem release identity" grep -Eq "verify ghcr.io/openctemio/openctem-server:v[0-9.]+ --certificate-identity https://github.com/openctemio/openctem/.github/workflows/docker-publish.yml@refs/tags/v[0-9.]+" "$d/log"
check "the configuration check ran before up" bash -c "[ \$(grep -n 'check-config' '$d/log' | cut -d: -f1) -lt \$(grep -n '^compose up' '$d/log' | cut -d: -f1) ]"
check "credentials file written, mode 0600" bash -c "[ \$(stat -c %a '$d/first-admin.txt') = 600 ] && grep -q TEMPSECRET '$d/first-admin.txt'"
check "bootstrap-admin got both administrators" grep -q "bootstrap-admin -email=admin@example.com -backup-email=breakglass@example.com -print-secrets" "$d/log"
check "summary names the app URL" grep -q "App:       https://ctem.example.com" "$d/out"
check "summary reports the sensor enrolled" grep -q "Bundled sensor: enrolled" "$d/out"
check "summary: the bundled sensor does not scan" grep -q "Bundled sensor: enrolled. It is there to fetch the vulnerability feed; it does not scan yet" "$d/out"
check "summary: where to add a sensor that scans" grep -q "Discovery > Sensors > Add sensor" "$d/out"
check "summary: no step that this release refuses" bash -c "! grep -qi 'shared sensors\|turns on' '$d/out'"
leak=""
for name in DB_SUPERUSER_PASSWORD DB_MIGRATE_PASSWORD DB_ADMIN_PASSWORD DB_PASSWORD REDIS_PASSWORD \
	APP_ENCRYPTION_KEY FINGERPRINT_KEY METRICS_TOKEN SENSOR_INSTANCE_ENROLLMENT_TOKEN; do
	v="$(sed -n "s/^$name=//p" "$d/deploy/.env")"
	[ -n "$v" ] || leak="$leak $name(empty)"
	grep -qF -- "$v" "$d/out" && leak="$leak $name"
done
grep -q TEMPSECRET "$d/out" && leak="$leak one-time-credential"
check "no secret on stdout or stderr${leak:+ (leaked:$leak)}" [ -z "$leak" ]

# The status directory exists, made by the installer and readable by the API,
# before anything that could mount it (Docker would make it root's).
check "backup-status made, mode 0755, by this user" bash -c "[ \"\$(stat -c '%a %u' '$d/deploy/backup-status')\" = '755 $(id -u)' ]"
d2="$(fixture)"
rc="$(STUB_WANT_DIR="$d2/deploy/backup-status" run_install "$d2" "${full_args[@]}" --credentials-file "$d2/first-admin.txt")"
check "backup-status exists before the first run of a container" bash -c "[ '$rc' = 0 ] && [ ! -e '$d2/deploy/backup-status.late' ]"
rmdir "$d2/deploy/backup-status" && : >"$d2/log"
rc="$(STUB_WANT_DIR="$d2/deploy/backup-status" run_install "$d2" --yes)"
check "rerun makes a missing backup-status again" bash -c "[ '$rc' = 0 ] && [ -d '$d2/deploy/backup-status' ] && [ ! -e '$d2/deploy/backup-status.late' ]"
if [ "$(id -u)" -ne 0 ]; then
	chmod 0500 "$d2/deploy/backup-status"
	rc="$(run_install "$d2" --yes)"
	check "a backup-status this user cannot write: warned with the command" bash -c "[ '$rc' = 0 ] && grep -q \"sudo chown -R $(id -u):$(id -g) '$d2/deploy/backup-status'\" '$d2/out'"
	chmod 0755 "$d2/deploy/backup-status"
fi
d2="$(fixture)"
(cd "$d2/deploy" && bash ./setup.sh ctem.example.com --version v9.9.9 >/dev/null)
check "setup.sh makes backup-status for a manual start" [ -d "$d2/deploy/backup-status" ]

# 5. A second run reuses .env untouched and does not bootstrap again.
sum="$(sha256sum "$d/deploy/.env")"
rm -f "$d/log"
rc="$(run_install "$d" "${full_args[@]}" --credentials-file "$d/second.txt")"
check "rerun: exit 0" [ "$rc" = 0 ] || cat "$d/out"
check "rerun: .env not changed" [ "$(sha256sum "$d/deploy/.env")" = "$sum" ]
check "rerun: no second bootstrap" bash -c "! grep -q bootstrap-admin '$d/log' && [ ! -e '$d/second.txt' ]"
check "rerun: says it reuses .env" grep -q "reusing .*/.env" "$d/out"

# 6. Dropping the sensor changes COMPOSE_FILE, with a backup and the change printed.
rc="$(run_install "$d" --yes --no-sensor)"
check "--no-sensor: exit 0" [ "$rc" = 0 ] || cat "$d/out"
check "--no-sensor: where to add a sensor that scans" grep -q "Discovery > Sensors > Add sensor" "$d/out"
check "--no-sensor: COMPOSE_FILE without the sensor" grep -qx "COMPOSE_FILE=docker-compose.yml" "$d/deploy/.env"
check "--no-sensor: backup of .env, mode 0600" bash -c "ls '$d'/deploy/.env.bak-* >/dev/null && [ \$(stat -c %a '$d'/deploy/.env.bak-*) = 600 ]"
check "--no-sensor: change printed" grep -q "changed COMPOSE_FILE from docker-compose.yml:docker-compose.sensor.yml to docker-compose.yml" "$d/out"
check "--set on an existing .env with another value fails" [ "$(run_install "$d" --yes --set GATEWAY_HTTPS_PORT=4443)" != 0 ]
check "--host other than the .env's fails" [ "$(run_install "$d" --yes --host other.example.com)" != 0 ]
check "--version other than the .env's fails" [ "$(run_install "$d" --yes --version v9.9.10)" != 0 ]

# 7. An older .env without COMPOSE_FILE (written by setup.sh before) gets it added.
d="$(fixture)"
(cd "$d/deploy" && bash ./setup.sh ctem.example.com --version v9.9.9 >/dev/null)
sed -i '/^COMPOSE_FILE=/d' "$d/deploy/.env"
rc="$(run_install "$d" --yes --no-sensor)"
check "old .env: exit 0" [ "$rc" = 0 ] || cat "$d/out"
check "old .env: COMPOSE_FILE added and printed" bash -c "grep -qx 'COMPOSE_FILE=docker-compose.yml' '$d/deploy/.env' && grep -q 'added COMPOSE_FILE=docker-compose.yml' '$d/out'"
check "old .env: no administrator answer, no bootstrap, command printed" bash -c "! grep -q bootstrap-admin '$d/log' && grep -q 'docker compose run --rm bootstrap-admin' '$d/out'"

# 8. Typed values are validated; a refused secret is never echoed.
d="$(fixture)"
for kv in "REDIS_PASSWORD=tooshort" "DB_PASSWORD=p@ss:word/with-url-chars-0123456789" "DB_PASSWORD=has\$dollar0123456789abcdefgh" \
	"APP_ENCRYPTION_KEY=nothex" "OPENCTEM_TRUSTED_PROXIES=a #comment" "lower=1" "COMPOSE_FILE=other.yml"; do
	rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --set "$kv")"
	check "--set ${kv%%=*} (bad value) refused" [ "$rc" != 0 ]
	case "${kv%%=*}" in *PASSWORD | *_KEY) check "--set ${kv%%=*}: value not echoed" bash -c "! grep -qF -- '${kv#*=}' '$d/out'" ;; esac
done
check "a refused --set writes no .env" [ ! -e "$d/deploy/.env" ]
check "lib: a good secret is accepted" bash -c "here='$d/deploy'; . '$d/deploy/lib/common.sh'; valid_setting REDIS_PASSWORD \$(printf 'x%.0s' \$(seq 1 40))"
check "lib: env_get reads data, never runs it" bash -c "f=\$(mktemp); printf 'A=\$(touch /tmp/should-not-exist-\$\$)\nB=\"quoted\"  # c\n' >\$f; here=/tmp; . '$d/deploy/lib/common.sh'; [ \"\$(env_get \$f B)\" = quoted ] && env_get \$f A >/dev/null && [ ! -e /tmp/should-not-exist-\$\$ ]; rm -f \$f"

# 9. setup.sh: --set lands in the new file; an existing .env is never overwritten.
d="$(fixture)"
(cd "$d/deploy" && bash ./setup.sh ctem.example.com --version v9.9.9 --set GATEWAY_HTTPS_PORT=4443 --set OPENCTEM_NET_PREFIX=172.30.99 >/dev/null)
check "setup --set replaces a line" grep -qx "GATEWAY_HTTPS_PORT=4443" "$d/deploy/.env"
check "setup --set appends a new line" grep -qx "OPENCTEM_NET_PREFIX=172.30.99" "$d/deploy/.env"
sum="$(sha256sum "$d/deploy/.env")"
check "setup refuses an existing .env" bash -c "! (cd '$d/deploy' && bash ./setup.sh ctem.example.com --version v9.9.9 >/dev/null 2>&1)"
check "setup left it untouched" [ "$(sha256sum "$d/deploy/.env")" = "$sum" ]

# 10. A signature that does not verify stops before anything is pulled or started.
d="$(fixture)"
rc="$(STUB_BAD_SIG=1 run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "bad signature: fails" [ "$rc" != 0 ]
check "bad signature: nothing pulled or started" bash -c "! grep -q '^compose \(pull\|up\)' '$d/log'"
check "bad signature: prints the command to see why" grep -q "cosign" "$d/out"

# 11. A tag that moved between the check and the pull stops before up.
d="$(fixture)"
rc="$(STUB_MOVED=1 run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "moved tag: fails before up" bash -c "[ '$rc' != 0 ] && ! grep -q '^compose up' '$d/log' && grep -q 'changed between the signature check and the pull' '$d/out'"

# 12. --no-verify says so loudly and prints the commands to verify by hand.
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --no-verify)"
check "--no-verify: exit 0" [ "$rc" = 0 ] || cat "$d/out"
check "--no-verify: warns and prints cosign verify commands" bash -c "grep -q 'SIGNATURE CHECK SKIPPED' '$d/out' && grep -q 'cosign verify ghcr.io/openctemio/openctem-server:v9.9.9' '$d/out' && ! grep -q '^run' '$d/log'"

# 13. A custom server image needs its own identity: refused by the release check.
d="$(fixture)"
(cd "$d/deploy" && bash ./setup.sh ctem.example.com --version v9.9.9 --set API_IMAGE=registry.example.com/team/server >/dev/null)
rc="$(run_install "$d" --yes --no-sensor)"
check "custom image: refused" bash -c "[ '$rc' != 0 ] && grep -q 'not a release image' '$d/out' && ! grep -q '^compose pull' '$d/log'"

# 14. Guards on a running stack.
d="$(fixture)"
rc="$(STUB_PS_DIR=/srv/elsewhere run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "stack of the same name elsewhere: fails with the line to add" bash -c "[ '$rc' != 0 ] && grep -q 'COMPOSE_PROJECT_NAME=' '$d/out' && ! grep -q '^compose up' '$d/log'"
d="$(fixture)"
rc="$(STUB_PS_DIR="$d/deploy" STUB_PS_FILES="$d/deploy/docker-compose.yml,$d/deploy/docker-compose.http-redirect.yml" run_install "$d" --yes --host ctem.example.com --version v9.9.9 --no-sensor)"
check "overlay the run would drop: fails with the COMPOSE_FILE line" bash -c "[ '$rc' != 0 ] && grep -q 'COMPOSE_FILE=docker-compose.yml:docker-compose.http-redirect.yml' '$d/out' && ! grep -q '^compose up' '$d/log'"

# 15. Host checks: a busy port stops the install (all problems listed); --force continues.
d="$(fixture)"
rc="$(STUB_BUSY_PORT=443 run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "busy port: fails before .env" bash -c "[ '$rc' != 0 ] && grep -q 'port 443 is in use' '$d/out' && [ ! -e '$d/deploy/.env' ]"
rc="$(STUB_BUSY_PORT=443 run_install "$d" --yes --host ctem.example.com --version v9.9.9 --force)"
check "busy port with --force: continues" [ "$rc" = 0 ]
d="$(fixture)"
rc="$(STUB_COMPOSE=2.17.0 run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "old Compose: fails" bash -c "[ '$rc' != 0 ] && grep -q 'older than 2.24.0' '$d/out'"

# 16. An IP address: no sensor by default.
d="$(fixture)"
rc="$(run_install "$d" --yes --host 192.0.2.10 --version v9.9.9)"
check "IP host: no sensor overlay by default" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml' '$d/deploy/.env'"

# 17. A rerun with the same console options passes; a different one names the line.
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --no-sensor --admin-port 28444)"
check "console option: first run exit 0" [ "$rc" = 0 ]
rc="$(run_install "$d" --yes --no-sensor --admin-port 28444)"
check "console option equal to .env: exit 0, no warning" bash -c "[ '$rc' = 0 ] && ! grep -q 'ignored' '$d/out'"
rc="$(run_install "$d" --yes --no-sensor --admin-port 28445)"
check "console option different from .env: fails naming the line" bash -c "[ '$rc' != 0 ] && grep -q 'OPENCTEM_ADMIN_PORT=28444' '$d/out'"

# 18. The configuration check: skipped while the API runs (its throwaway
# container cannot take the API's fixed address), and its failures told apart.
rm -f "$d/log"
rc="$(STUB_API_RUNNING=1 run_install "$d" --yes --no-sensor)"
check "API running: no throwaway check-config container, exit 0" bash -c "[ '$rc' = 0 ] && ! grep -q check-config '$d/log' && grep -q 'the API is running' '$d/out'"
d="$(fixture)"
rc="$(STUB_CHECK=invalid run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "invalid configuration: fails before up, says so" bash -c "[ '$rc' != 0 ] && grep -q 'refuses this configuration' '$d/out' && ! grep -q '^compose up' '$d/log'"
d="$(fixture)"
rc="$(STUB_CHECK=docker run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "check that could not run: not blamed on the configuration" bash -c "[ '$rc' != 0 ] && grep -q 'could not run' '$d/out' && ! grep -q 'refuses this configuration' '$d/out'"

# 19. A git checkout not at a release tag never installs its stale VERSION.
d="$(fixture)"
printf 'v0.20.1\n' >"$d/deploy/VERSION"
g() { GIT_CONFIG_GLOBAL=/dev/null git -C "$d" -c user.name=t -c user.email=t@example.com "$@" >/dev/null 2>&1; }
g init -q && g add deploy && g commit -q -m init
rc="$(run_install "$d" --yes --host ctem.example.com --no-sensor)"
check "checkout off a tag, no --version: fails, writes nothing" bash -c "[ '$rc' != 0 ] && grep -q 'not at a release tag' '$d/out' && grep -q -- '--version' '$d/out' && [ ! -e '$d/deploy/.env' ]"
rc="$(run_install "$d" --yes --host ctem.example.com --no-sensor --version v9.9.9)"
check "checkout off a tag, --version given: installs it" bash -c "[ '$rc' = 0 ] && grep -qx 'OPENCTEM_VERSION=v9.9.9' '$d/deploy/.env'"
mv "$d/deploy/.env" "$d/env.first"
g tag v9.9.8
rc="$(run_install "$d" --yes --host ctem.example.com --no-sensor)"
check "checkout at a release tag: installs the tag, not VERSION" bash -c "[ '$rc' = 0 ] && grep -qx 'OPENCTEM_VERSION=v9.9.8' '$d/deploy/.env'"
d="$(fixture)"
printf 'v9.9.7\n' >"$d/deploy/VERSION"
rc="$(run_install "$d" --yes --host ctem.example.com --no-sensor)"
check "bundle (no git): installs its VERSION" bash -c "[ '$rc' = 0 ] && grep -qx 'OPENCTEM_VERSION=v9.9.7' '$d/deploy/.env'"

# 20. A rerun without --sensor/--no-sensor keeps what the install has.
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --no-sensor)"
rc="$(run_install "$d" --yes)"
check "rerun without a sensor flag keeps a no-sensor install (DNS name)" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml' '$d/deploy/.env'"

# 21. The running-stack guard refuses before .env is touched.
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
sum="$(sha256sum "$d/deploy/.env")"
running="$d/deploy/docker-compose.yml,$d/deploy/docker-compose.sensor.yml,$d/deploy/docker-compose.http-redirect.yml"
rc="$(STUB_PS_DIR="$d/deploy" STUB_PS_FILES="$running" run_install "$d" --yes --no-sensor)"
check "guard refusal: fails naming the overlay" bash -c "[ '$rc' != 0 ] && grep -q 'COMPOSE_FILE=docker-compose.yml:docker-compose.http-redirect.yml' '$d/out'"
check "guard refusal: .env untouched, no backup" bash -c "[ \"\$(sha256sum '$d/deploy/.env')\" = '$sum' ] && ! ls '$d'/deploy/.env.bak-* >/dev/null 2>&1"

# 22. Dropping the running sensor: only on an explicit --no-sensor.
running="$d/deploy/docker-compose.yml,$d/deploy/docker-compose.sensor.yml"
sed -i 's/^COMPOSE_FILE=.*/COMPOSE_FILE=docker-compose.yml/' "$d/deploy/.env"
rc="$(STUB_PS_DIR="$d/deploy" STUB_PS_FILES="$running" run_install "$d" --yes)"
check "sensor running, .env edited without it, no flag: kept (rerun keeps the running set)" bash -c "[ '$rc' != 0 ] && grep -q 'COMPOSE_FILE=docker-compose.yml:docker-compose.sensor.yml' '$d/out'"
rc="$(STUB_PS_DIR="$d/deploy" STUB_PS_FILES="$running" run_install "$d" --yes --no-sensor)"
check "sensor running, explicit --no-sensor: allowed" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml' '$d/deploy/.env'"

# 23. A sensor profile image is verified against its release tag's identity.
# shellcheck source=lib/common.sh
id_of() { (source "$src/lib/common.sh" >/dev/null 2>&1; signing_identity "$1"); }
check "relay profile image: release tag identity" [ "$(id_of ghcr.io/openctemio/sensor:v0.42.0-relay)" = "https://github.com/openctemio/sensor/.github/workflows/docker-publish.yml@refs/tags/v0.42.0" ]
check "plain sensor image: unchanged identity" [ "$(id_of ghcr.io/openctemio/sensor:v0.41.1)" = "https://github.com/openctemio/sensor/.github/workflows/docker-publish.yml@refs/tags/v0.41.1" ]
check "server image: unchanged identity" [ "$(id_of ghcr.io/openctemio/openctem-server:v0.24.1)" = "https://github.com/openctemio/openctem/.github/workflows/docker-publish.yml@refs/tags/v0.24.1" ]

# 24. docker-compose.override.yml: listed last when it exists, never when absent.
d="$(fixture)"
printf 'services: {}\n' >"$d/deploy/docker-compose.override.yml"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "override present, new install: listed last" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml:docker-compose.sensor.yml:docker-compose.override.yml' '$d/deploy/.env'"
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "override absent, new install: not listed" bash -c "[ '$rc' = 0 ] && ! grep -q override '$d/deploy/.env'"
printf 'services: {}\n' >"$d/deploy/docker-compose.override.yml"
rc="$(run_install "$d" --yes)"
check "rerun with a new override: added last, said so" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml:docker-compose.sensor.yml:docker-compose.override.yml' '$d/deploy/.env' && grep -q 'docker-compose.override.yml is now listed in COMPOSE_FILE' '$d/out'"
rc="$(run_install "$d" --yes --no-sensor)"
check "rerun dropping the sensor keeps the override last" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml:docker-compose.override.yml' '$d/deploy/.env'"
rm -f "$d/deploy/docker-compose.override.yml"
rc="$(run_install "$d" --yes --no-sensor)"
check "override file removed: rerun does not list it" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml' '$d/deploy/.env'"

# 25. The summary names the feed mode and what it needs.
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "summary, sensor on: relay through the bundled sensor, hosts named" bash -c "[ '$rc' = 0 ] && grep -q 'Vulnerability feed: the bundled sensor relays the feed' '$d/out' && grep -q 'github.com, release-assets.githubusercontent.com and objects.githubusercontent.com' '$d/out' && grep -q 'docs.openctem.io/operations/vulnerability-feed-setup/' '$d/out'"
d="$(fixture)"
rc="$(run_install "$d" --yes --host 192.0.2.10 --version v9.9.9)"
check "summary, IP host without sensor: direct, says why and how to add it" bash -c "[ '$rc' = 0 ] && grep -q 'Vulnerability feed: direct' '$d/out' && grep -q 'OPENCTEM_EGRESS_PROXY' '$d/out' && grep -q 'left out because the host is an IP address' '$d/out' && grep -q -- '--sensor' '$d/out'"
rc="$(run_install "$d" --yes)"
check "summary, rerun: mode lives in the database, plus the needs" bash -c "[ '$rc' = 0 ] && grep -q 'Feed delivery' '$d/out' && grep -q 'Without the bundled sensor: direct mode' '$d/out' && ! grep -q 'left out because' '$d/out'"
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --no-sensor --set VULNFEED_BUNDLE_DIR=/vulnfeed)"
check "summary, explicit --no-sensor on a DNS name: no IP-address remark" bash -c "[ '$rc' = 0 ] && ! grep -q 'left out because' '$d/out'"
check "summary, bundle dir: offline folder, 7-day rule" bash -c "grep -q 'Vulnerability feed: offline folder' '$d/out' && grep -q 'older than 7 days is refused' '$d/out' && ! grep -q 'Vulnerability feed: direct' '$d/out'"
# 25b. The summary says how to open the console: the tunnel while it is on
# loopback, the address once it is published, and what a backup holds.
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --no-sensor)"
check "summary, console on loopback: the tunnel command and its address" bash -c "[ '$rc' = 0 ] && grep -qF 'ssh -L 8443:127.0.0.1:8443 you@ctem.example.com' '$d/out' && grep -qF 'https://localhost:8443/' '$d/out'"
check "summary, console on loopback: no address that does not answer" bash -c "! grep -q 'Console:.*https://ctem.example.com:8443' '$d/out'"
check "summary, backup: what it holds, not encrypted, and the command" bash -c "grep -q 'backup.sh backup .*database, files and keys' '$d/out' && [ \$(grep -c 'Backups: not encrypted.*backup-encryption on' '$d/out') = 1 ]"
d="$(fixture)"
rc="$(run_install "$d" --yes --host 192.0.2.10 --version v9.9.9 --admin-port 9443)"
check "summary, IP host and another port: the tunnel follows" bash -c "[ '$rc' = 0 ] && grep -qF 'ssh -L 9443:127.0.0.1:9443 you@192.0.2.10' '$d/out' && grep -qF 'https://localhost:9443/' '$d/out'"
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --set OPENCTEM_ADMIN_BIND=10.1.2.3)"
check "summary, console published: its address, no tunnel" bash -c "[ '$rc' = 0 ] && grep -q 'Console: .*https://ctem.example.com:8443' '$d/out' && ! grep -q 'ssh -L' '$d/out'"
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --admin-host admin.example.com)"
check "summary, console with its own name: that name, no tunnel" bash -c "[ '$rc' = 0 ] && grep -q 'Console: .*https://admin.example.com' '$d/out' && ! grep -q 'ssh -L' '$d/out'"
(cd "$d/deploy" && rm -f .env && bash ./setup.sh ctem.example.com --version v9.9.9 --admin-bind 10.1.2.3 >"$d/out" 2>&1) || true
check "setup, console published: no tunnel to a port that is not on loopback" bash -c "grep -q 'published on 10.1.2.3' '$d/out' && ! grep -q 'ssh -L' '$d/out'"
check "summary has no middle-dot separator" bash -c "! grep -q ' · ' '$d/out'"

# 26. The recovery kit, unattended: a passphrase file writes the kit (0600)
# with the passphrase on the container's stdin only; without one the install
# finishes with one loud warning and writes nothing secret.
d="$(fixture)"
pass_file="$d/recovery-pass"
kit_pass="generated-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
(umask 077 && printf '%s\n' "$kit_pass" >"$pass_file")
rm -f "$d/log"
rc="$(run_install "$d" "${full_args[@]}" --credentials-file "$d/first-admin.txt" --recovery-kit-out "$d/kit.age" --recovery-passphrase-file "$pass_file")"
check "kit: exit 0" [ "$rc" = 0 ] || cat "$d/out"
check "kit: written, mode 0600" bash -c "[ \$(stat -c %a '$d/kit.age') = 600 ] && grep -q age-encryption '$d/kit.age'"
check "kit: the passphrase went to the container on stdin" bash -c "[ \"\$(cat '$d/kit-stdin')\" = '$kit_pass' ]"
check "kit: the passphrase is on no command line and in no output" bash -c "! grep -qF -- '$kit_pass' '$d/log' '$d/out'"
check "kit: check code and path in the summary" bash -c "grep -q 'Check code: K7Q2XM' '$d/out' && grep -q 'Recovery kit: $d/kit.age' '$d/out'"
check "kit: written after the stack is healthy, before the administrators" bash -c "[ \$(grep -n 'recovery-kit create' '$d/log' | cut -d: -f1) -gt \$(grep -n '^compose up' '$d/log' | cut -d: -f1) ] && [ \$(grep -n 'recovery-kit create' '$d/log' | cut -d: -f1) -lt \$(grep -n 'bootstrap-admin' '$d/log' | cut -d: -f1) ]"
check "kit: no partial file left" bash -c "! ls '$d'/kit.age.partial.* >/dev/null 2>&1"
check "kit: backup cipher_pass made once, 0600 in a 0700 directory" bash -c "[ \$(stat -c %a '$d/deploy/backup-secrets') = 700 ] && [ \$(stat -c %a '$d/deploy/backup-secrets/cipher_pass') = 600 ] && [ \$(wc -c <'$d/deploy/backup-secrets/cipher_pass') -ge 40 ]"
check "kit: no warning about a missing kit" bash -c "! grep -q 'NO RECOVERY KIT' '$d/out'"
cp_sum="$(sha256sum "$d/deploy/backup-secrets/cipher_pass")"
rm -f "$d/log"
rc="$(run_install "$d" --yes)"
check "kit rerun: no second kit, says it was made" bash -c "[ '$rc' = 0 ] && ! grep -q 'recovery-kit create' '$d/log' && grep -q 'Recovery kit: made by an earlier run' '$d/out'"
check "kit rerun: cipher_pass kept" [ "$(sha256sum "$d/deploy/backup-secrets/cipher_pass")" = "$cp_sum" ]

d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9)"
check "no kit flags, no terminal: finishes" [ "$rc" = 0 ] || cat "$d/out"
check "no kit flags: one loud warning with the command" bash -c "[ \$(grep -c 'NO RECOVERY KIT WAS WRITTEN' '$d/out') = 1 ] && grep -q './openctem recovery-kit create' '$d/out'"
check "no kit flags: no kit command ran" bash -c "! grep -q 'recovery-kit create' '$d/log'"

d="$(fixture)"
touch "$d/exists.age"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --recovery-kit-out "$d/exists.age" --recovery-passphrase-file "$pass_file")"
check "kit over an existing file: fails before .env" bash -c "[ '$rc' != 0 ] && grep -q 'never written over a file' '$d/out' && [ ! -e '$d/deploy/.env' ]"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --recovery-kit-out "$d/new.age")"
check "--recovery-kit-out without a passphrase file and no terminal: fails before .env" bash -c "[ '$rc' != 0 ] && grep -q -- '--recovery-passphrase-file' '$d/out' && [ ! -e '$d/deploy/.env' ]"
printf 'short\n' >"$d/short-pass"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --recovery-passphrase-file "$d/short-pass")"
check "short passphrase: fails before .env, value not echoed" bash -c "[ '$rc' != 0 ] && grep -q 'at least 12 characters' '$d/out' && ! grep -qsw short '$d/log' && [ ! -e '$d/deploy/.env' ]"

d="$(fixture)"
rc="$(STUB_NO_KIT=1 run_install "$d" --yes --host ctem.example.com --version v9.9.9 --recovery-kit-out "$d/kit.age" --recovery-passphrase-file "$pass_file")"
check "release without the command: finishes, says what to back up" bash -c "[ '$rc' = 0 ] && grep -q 'cannot write a recovery kit' '$d/out' && [ ! -e '$d/kit.age' ]"

check "lib: a typed check code is read the forgiving way" bash -c "here='$d/deploy'; . '$d/deploy/lib/common.sh'; . '$d/deploy/lib/recovery-kit.sh'; [ \"\$(rk_normalize ' k7q-2xm ')\" = K7Q2XM ] && [ \"\$(rk_normalize 'o1l')\" = 011 ]"
check "lib: the code must be typed back (a wrong answer asks again)" bash -c "here='$d/deploy'; oc_prog=t; . '$d/deploy/lib/common.sh'; . '$d/deploy/lib/recovery-kit.sh'; rk_code=K7Q2XM; printf 'WRONG1\nk7q 2xm\n' | rk_show_and_confirm '$d/kit.age' 1 | grep 'recovery kit confirmed' >/dev/null"

# 27. Encrypting backups is an option (docs/specs/backup-encryption-option.md).
be_key=deploy/backup-secrets/backup_encryption
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --recovery-kit-out "$d/kit.age" --recovery-passphrase-file "$pass_file")"
check "backups, unattended: not encrypted" bash -c "[ '$rc' = 0 ] && [ ! -e '$d/$be_key' ] && grep -q 'Backups: not encrypted' '$d/out'"
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --encrypt-backups)"
check "--encrypt-backups without a passphrase: fails before .env, names the option" bash -c "[ '$rc' != 0 ] && grep -q -- '--recovery-passphrase-file' '$d/out' && [ ! -e '$d/deploy/.env' ]"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --encrypt-backups --recovery-kit-out "$d/kit.age" --recovery-passphrase-file "$pass_file")"
check "--encrypt-backups: on, 0600" bash -c "[ '$rc' = 0 ] && [ \$(stat -c %a '$d/$be_key') = 600 ] && grep -q '^# recipient: age1' '$d/$be_key'" || cat "$d/out"
check "--encrypt-backups: one plain line in the summary" bash -c "[ \$(grep -c 'Backups: ' '$d/out') = 1 ] && grep -q 'Backups: encrypted with the recovery passphrase' '$d/out'"
check "--encrypt-backups: the passphrase only on stdin" bash -c "[ \"\$(cat '$d/backup-key-stdin')\" = '$kit_pass' ] && ! grep -qF -- '$kit_pass' '$d/log' '$d/out'"
be_sum="$(sha256sum "$d/$be_key")"
rc="$(run_install "$d" --yes)"
check "a second run keeps it and asks nothing" bash -c "[ '$rc' = 0 ] && grep -q 'Backups: encrypted' '$d/out'"
check "a second run keeps the same key" [ "$(sha256sum "$d/$be_key")" = "$be_sum" ]
rc="$(run_install "$d" --yes --encrypt-backups)"
check "--encrypt-backups when it is on already: nothing to do" bash -c "[ '$rc' = 0 ] && [ \"\$(sha256sum '$d/$be_key')\" = '$be_sum' ]"
d="$(fixture)"
rc="$(OPENCTEM_INSTALL_ENCRYPT_BACKUPS=yes run_install "$d" --yes --host ctem.example.com --version v9.9.9 --recovery-kit-out "$d/kit.age" --recovery-passphrase-file "$pass_file")"
check "OPENCTEM_INSTALL_ENCRYPT_BACKUPS=yes does the same" [ -s "$d/$be_key" ]
d="$(fixture)"
rc="$(STUB_NO_BACKUP_KEY=1 run_install "$d" --yes --host ctem.example.com --version v9.9.9 --encrypt-backups --recovery-kit-out "$d/kit.age" --recovery-passphrase-file "$pass_file")"
check "a release that cannot: the install finishes and says so" bash -c "[ '$rc' = 0 ] && [ ! -e '$d/$be_key' ] && grep -q 'Backups: not encrypted' '$d/out' && grep -q 'cannot encrypt backups' '$d/out'"
# At a terminal: the question comes once, right after the kit's passphrase.
if command -v script >/dev/null; then
	tty_install() { # tty_install <fixture> <answer to the question>
		local d="$1"
		printf '%s\n%s\n%s\n%s\nY\nK7Q2XM\n' "$kit_pass" "$kit_pass" "$d/kit.age" "$2" |
			env PATH="$d/bin:$PATH" STUB_LOG="$d/log" STUB_ROOT="$d" STUB_DIGEST="$DIGEST" OPENCTEM_INSTALL_TENABLE_CONNECTOR=no \
				OPENCTEM_INSTALL_ACME_EMAIL=ops@example.com OPENCTEM_INSTALL_SENSOR=no \
				OPENCTEM_INSTALL_ADMIN_EMAIL=admin@example.com OPENCTEM_INSTALL_BACKUP_ADMIN_EMAIL=breakglass@example.com \
				script -qec "bash '$d/deploy/install.sh' --host ctem.example.com --version v9.9.9 --credentials-file '$d/first-admin.txt'" /dev/null >"$d/out" 2>&1 && echo 0 || echo $?
	}
	d="$(fixture)"
	rc="$(tty_install "$d" "")"
	check "terminal, Enter: asked once, not encrypted" bash -c "[ '$rc' = 0 ] && [ \$(grep -c 'Encrypt backups with this passphrase' '$d/out') = 1 ] && [ ! -e '$d/$be_key' ]" || tail -20 "$d/out"
	d="$(fixture)"
	rc="$(tty_install "$d" y)"
	check "terminal, yes: encrypted with the passphrase typed before" bash -c "[ '$rc' = 0 ] && [ -s '$d/$be_key' ] && [ \"\$(cat '$d/backup-key-stdin')\" = '$kit_pass' ]" || tail -20 "$d/out"
fi

# 30. The installation's own Tenable.sc connector.
tc() { OPENCTEM_INSTALL_TENABLE_CONNECTOR="$1" run_install "${@:2}"; }
d="$(fixture)"
rc="$(OPENCTEM_INSTALL_TENABLE_CONNECTOR="" run_install "$d" "${full_args[@]}" --credentials-file "$d/first-admin.txt" --org-name "Example Corp" --org-owner-email owner@example.com)"
check "connector: a new install with a DNS name gets it" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml:docker-compose.sensor.yml:docker-compose.tenable-connector.yml' '$d/deploy/.env'" || cat "$d/out"
check "connector: setup.sh generated its token" grep -qE '^TENABLE_CONNECTOR_ENROLLMENT_TOKEN=octe_[A-Za-z0-9]{49}$' "$d/deploy/.env"
check "connector: its image verified against the connector-tenable identity" grep -q "verify ghcr.io/openctemio/connector-tenable:$CONNECTOR_VERSION --certificate-identity https://github.com/openctemio/connector-tenable/.github/workflows/images.yml@refs/tags/$CONNECTOR_VERSION" "$d/log"
check "connector: registered after the organization was created, then restarted" bash -c "b=\$(grep -n 'bootstrap-admin' '$d/log' | head -n1 | cut -d: -f1); r=\$(grep -n 'run --rm -T tenable-connector-enrollment' '$d/log' | cut -d: -f1); x=\$(grep -n 'restart tenable-connector' '$d/log' | cut -d: -f1); [ -n \"\$r\" ] && [ -n \"\$x\" ] && [ \"\$b\" -lt \"\$r\" ] && [ \"\$r\" -lt \"\$x\" ]"
check "connector: summary says enrolled" grep -q 'Tenable.sc connector ("This platform" in the Tenable.sc integration dialog): enrolled.' "$d/out"
check "connector: the token is never printed" bash -c "t=\$(sed -n 's/^TENABLE_CONNECTOR_ENROLLMENT_TOKEN=//p' '$d/deploy/.env'); ! grep -qF \"\$t\" '$d/out' && ! grep -qF \"\$t\" '$d/log'"
rm -f "$d/log"
rc="$(STUB_TCONN=noorg tc "" "$d" --yes)"
check "connector: rerun keeps it; no organization yet: idle, says what to do" bash -c "[ '$rc' = 0 ] && grep -q 'docker-compose.tenable-connector.yml' '$d/deploy/.env' && grep -q 'idle until the organization exists' '$d/out' && ! grep -q 'restart tenable-connector' '$d/log'"
rc="$(STUB_TCONN=several tc "" "$d" --yes)"
check "connector: several organizations, none chosen: not used, says where to choose" bash -c "[ '$rc' = 0 ] && grep -q 'choose its organization in the admin console' '$d/out'"
rc="$(STUB_TCONN=fail tc "" "$d" --yes)"
check "connector: a failed enrollment step does not fail the install, names the command" bash -c "[ '$rc' = 0 ] && grep -q 'docker compose run --rm tenable-connector-enrollment' '$d/out'"
rc="$(tc no "$d" --yes)"
check "connector: explicit --no-tenable-connector drops it" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml:docker-compose.sensor.yml' '$d/deploy/.env'"
rc="$(tc "" "$d" --yes --tenable-connector)"
check "connector: --tenable-connector adds it back on a rerun" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml:docker-compose.sensor.yml:docker-compose.tenable-connector.yml' '$d/deploy/.env'"
d="$(fixture)"
rc="$(tc "" "$d" --yes --host 192.0.2.10 --version v9.9.9)"
check "connector: an IP host leaves it out by default" bash -c "[ '$rc' = 0 ] && grep -qx 'COMPOSE_FILE=docker-compose.yml' '$d/deploy/.env'"
d="$(fixture)"
running="$d/deploy/docker-compose.yml,$d/deploy/docker-compose.tenable-connector.yml"
rc="$(STUB_PS_DIR="$d/deploy" STUB_PS_FILES="$running" tc "" "$d" --yes --host ctem.example.com --version v9.9.9 --no-sensor)"
check "connector: a fresh .env next to a running connector keeps it" bash -c "[ '$rc' = 0 ] && grep -q '^COMPOSE_FILE=.*docker-compose.tenable-connector.yml' '$d/deploy/.env'"
check "lib: guard drops only listed overlays" bash -c "here='$d/deploy'; oc_prog=t; . '$d/deploy/lib/common.sh'; running_stack_dirs() { :; }; running_stack_files() { printf 'docker-compose.sensor.yml\ndocker-compose.tenable-connector.yml\n'; }; (guard_running_stack p docker-compose.yml 'docker-compose.sensor.yml docker-compose.tenable-connector.yml') && ! (guard_running_stack p docker-compose.yml docker-compose.sensor.yml) 2>/dev/null"

# The connector refuses this host's own addresses and the other local
# Docker networks: written at setup, warned about when an .env has none.
d="$(fixture)"
printf '#!/usr/bin/env bash\necho "2: eth0    inet 192.0.2.7/24 brd 192.0.2.255 scope global eth0"\necho "2: eth0    inet6 2001:db8::7/64 scope global"\n' >"$d/bin/ip"
chmod +x "$d/bin/ip"
(cd "$d/deploy" && env PATH="$d/bin:$PATH" STUB_LOG="$d/log" STUB_SUBNET=198.51.100.0/24 bash setup.sh ctem.example.com --version v9.9.9 >/dev/null)
check "connector: setup.sh lists the host's addresses and Docker networks to refuse" grep -qx 'TENABLE_CONNECTOR_DENY_EXTRA=192.0.2.7,198.51.100.0/24,2001:db8::7' "$d/deploy/.env"
rm -f "$d/deploy/.env"
(cd "$d/deploy" && env PATH="$d/bin:$PATH" STUB_LOG="$d/log" bash setup.sh ctem.example.com --version v9.9.9 --set TENABLE_CONNECTOR_DENY_EXTRA=203.0.113.9 >/dev/null)
check "connector: an operator's own list is kept as typed" bash -c "[ \$(grep -c '^TENABLE_CONNECTOR_DENY_EXTRA=' '$d/deploy/.env') = 1 ] && grep -qx 'TENABLE_CONNECTOR_DENY_EXTRA=203.0.113.9' '$d/deploy/.env'"
d="$(fixture)"
rc="$(tc "" "$d" --yes --host ctem.example.com --version v9.9.9)"
sed -i '/^TENABLE_CONNECTOR_DENY_EXTRA=/d' "$d/deploy/.env"
rc="$(tc "" "$d" --yes)"
check "connector: an .env without the list is warned about" bash -c "[ '$rc' = 0 ] && grep -q 'TENABLE_CONNECTOR_DENY_EXTRA is empty' '$d/out'"

# Console bind: loopback by default, --admin-bind for one IPv4 address of the host.
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --no-sensor)"
check "console bind: default publishes the console on loopback" bash -c "[ '$rc' = 0 ] && grep -qx 'OPENCTEM_ADMIN_BIND=127.0.0.1' '$d/deploy/.env'"
# shellcheck disable=SC2016 # the Compose expression, literally
check "console bind: compose default is loopback too" grep -q '"${OPENCTEM_ADMIN_BIND:-127.0.0.1}:${OPENCTEM_ADMIN_PORT:-8443}' "$d/deploy/docker-compose.yml"
check "console bind: compose never falls back to GATEWAY_BIND" bash -c "! grep -q 'OPENCTEM_ADMIN_BIND:-\${GATEWAY_BIND' '$d/deploy/docker-compose.yml'"
rc="$(run_install "$d" --yes --admin-bind 10.0.0.5)"
check "console bind: a different --admin-bind on a rerun fails naming the line" bash -c "[ '$rc' != 0 ] && grep -q 'OPENCTEM_ADMIN_BIND=127.0.0.1' '$d/out'"
rc="$(run_install "$d" --yes --admin-bind 127.0.0.1)"
check "console bind: the same --admin-bind on a rerun passes" [ "$rc" = 0 ]
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --no-sensor --admin-bind 10.0.0.5)"
check "console bind: --admin-bind is written" bash -c "[ '$rc' = 0 ] && grep -qx 'OPENCTEM_ADMIN_BIND=10.0.0.5' '$d/deploy/.env'"
for bad in 2001:db8::5 0.0.0.0 10.0.0.256 office; do
	d="$(fixture)"
	rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --no-sensor --admin-bind "$bad")"
	check "console bind: --admin-bind $bad is refused, nothing written" bash -c "[ '$rc' != 0 ] && [ ! -e '$d/deploy/.env' ]"
done
d="$(fixture)"
rc="$(run_install "$d" --yes --host ctem.example.com --version v9.9.9 --no-sensor --admin-host admin.example.com --admin-bind 10.0.0.5)"
check "console bind: --admin-bind with host mode is refused" [ "$rc" != 0 ]
d="$(fixture)"
(cd "$d/deploy" && env PATH="$d/bin:$PATH" bash setup.sh ctem.example.com --version v9.9.9 --admin-cidrs "198.51.100.0/24" >"$d/out" 2>&1)
check "console bind: --admin-cidrs alone says the console is still on loopback" grep -q -- "also publish it there with --admin-bind" "$d/out"

# Upgrade: --upgrade-from moves the settings, verifies and pins the new
# images, and leaves no secret in the old directory.
old="$(fixture)"
rc="$(run_install "$old" --yes --host ctem.example.com --version v9.9.8 --no-sensor)"
check "upgrade: old install ok" [ "$rc" = 0 ]
mkdir -p "$old/deploy/certs" "$old/deploy/backup-secrets"
echo key >"$old/deploy/certs/tls.key"
echo pass >"$old/deploy/backup-secrets/cipher_pass"
echo "# recipient: age1moved" >"$old/deploy/backup-secrets/backup_encryption"
cp "$old/deploy/.env" "$old/deploy/.env.bak-20260101T000000Z"
secret_before="$(sed -n 's/^APP_ENCRYPTION_KEY=//p' "$old/deploy/.env")"
new="$(fixture)"
cp -R "$old/bin/." "$new/bin/"
rc="$(run_install "$new" --yes --version v9.9.9 --upgrade-from 2>/dev/null)"
check "upgrade: --upgrade-from needs a directory" [ "$rc" != 0 ]
rc="$(run_install "$new" --yes --version v9.9.7 --upgrade-from "$old/deploy")"
check "upgrade: a downgrade is refused, nothing moved" bash -c "[ '$rc' != 0 ] && [ ! -e '$new/deploy/.env' ] && [ -e '$old/deploy/.env' ]"
rm -f "$new/log"
rc="$(STUB_PS_DIR="$old/deploy" run_install "$new" --yes --version v9.9.9 --upgrade-from "$old/deploy")"
check "upgrade: exit 0" [ "$rc" = 0 ] || cat "$new/out"
check "upgrade: .env moved with the new release, mode 0600" bash -c "grep -qx 'OPENCTEM_VERSION=v9.9.9' '$new/deploy/.env' && [ \$(stat -c %a '$new/deploy/.env') = 600 ]"
check "upgrade: secrets kept" bash -c "grep -qx 'APP_ENCRYPTION_KEY=$secret_before' '$new/deploy/.env'"
check "upgrade: TLS key and backup secrets moved" bash -c "[ -f '$new/deploy/certs/tls.key' ] && [ -f '$new/deploy/backup-secrets/cipher_pass' ]"
check "upgrade: encrypted backups stay on" bash -c "grep -q age1moved '$new/deploy/backup-secrets/backup_encryption' && grep -q 'Backups: encrypted with the recovery passphrase' '$new/out'"
check "upgrade: every release image verified at the new release before the pull" bash -c "[ \$(grep -c '^run .* verify ghcr.io/openctemio/.*:v9.9.9 ' '$new/log') = 5 ] && [ \$(grep -n '^run' '$new/log' | tail -n 1 | cut -d: -f1) -lt \$(grep -n '^compose pull' '$new/log' | cut -d: -f1) ]"
check "upgrade: the old directory keeps no .env, backup, TLS key or backup secret" bash -c "[ ! -e '$old/deploy/.env' ] && ! ls '$old'/deploy/.env.bak-* >/dev/null 2>&1 && [ ! -e '$old/deploy/certs' ] && [ ! -e '$old/deploy/backup-secrets' ]"
check "upgrade: the old directory says where the install went" grep -q "$new/deploy" "$old/deploy/UPGRADED.txt"
check "upgrade: no marker left" [ ! -e "$new/deploy/.upgrade-from" ]
rc="$(run_install "$new" --yes --version v9.9.9 --upgrade-from "$old/deploy")"
check "upgrade: a second --upgrade-from into an installed directory is refused" [ "$rc" != 0 ]
other="$(fixture)"
rc="$(run_install "$other" --yes --version v9.9.9 --upgrade-from "$old/deploy")"
check "upgrade: an already upgraded directory says so" bash -c "[ '$rc' != 0 ] && grep -q UPGRADED.txt '$other/out'"
# A signature that does not verify stops before the pull; a rerun resumes.
old="$(fixture)"
run_install "$old" --yes --host ctem.example.com --version v9.9.8 --no-sensor >/dev/null
new="$(fixture)"
rc="$(STUB_BAD_SIG=1 run_install "$new" --yes --version v9.9.9 --upgrade-from "$old/deploy")"
check "upgrade: a bad signature stops it, the old .env stays" bash -c "[ '$rc' != 0 ] && [ -e '$old/deploy/.env' ] && ! grep -q '^compose pull' '$new/log' 2>/dev/null"
rc="$(run_install "$new" --yes --version v9.9.9 --upgrade-from "$old/deploy")"
check "upgrade: a rerun resumes and finishes" bash -c "[ '$rc' = 0 ] && [ ! -e '$old/deploy/.env' ] && grep -q 'resuming the upgrade' '$new/out'"
# In place (git checkout at the new tag, here --version).
d="$(fixture)"
run_install "$d" --yes --host ctem.example.com --version v9.9.8 --no-sensor >/dev/null
rm -f "$d/log"
rc="$(run_install "$d" --yes --upgrade --version v9.9.9)"
check "upgrade in place: exit 0, release changed" bash -c "[ '$rc' = 0 ] && grep -qx 'OPENCTEM_VERSION=v9.9.9' '$d/deploy/.env'"
check "upgrade in place: images verified at the new release" bash -c "[ \$(grep -c '^run .* verify ghcr.io/openctemio/.*:v9.9.9 ' '$d/log') = 5 ]"
rc="$(run_install "$d" --yes --upgrade --version v9.9.8)"
check "upgrade in place: a downgrade is refused" bash -c "[ '$rc' != 0 ] && grep -qx 'OPENCTEM_VERSION=v9.9.9' '$d/deploy/.env'"
rc="$(run_install "$d" --yes --upgrade --upgrade-from "$old/deploy")"
check "upgrade: --upgrade and --upgrade-from are exclusive" [ "$rc" != 0 ]

# db-check: run the compose file's wrapper with a stub runner. An image older
# than the compose file has no `check`; the message must say what to do.
d="$(fixture)"
awk '/^  db-check:/{s=1;next} s&&/^  [a-z]/{exit} s&&/^      - \|$/{b=1;next} b&&/^      - /{exit} b&&/^    [a-z_]+:/{exit} b' \
	"$src/docker-compose.yml" | sed -e 's/^        //' -e 's/\$\$/$/g' >"$d/db-check.sh"
# shellcheck disable=SC2016 # expanded by the stub, not here
printf '%s\n' '#!/bin/sh' 'echo "$*" >"$STUB_ARGS"' '[ -z "$STUB_SAY" ] || echo "$STUB_SAY" >&2' 'exit "$STUB_RC"' >"$d/bin/openctem-migrate"
chmod +x "$d/bin/openctem-migrate"
db_check() { # db_check <runner exit> <runner message>
	rc=0
	PATH="$d/bin:$PATH" STUB_ARGS="$d/args" STUB_RC="$1" STUB_SAY="$2" \
		sh -c "$(cat "$d/db-check.sh")" db-check -path=/migrations -database postgres://h/db check >"$d/out" 2>&1 || rc=$?
}
check "db-check: the compose file has the wrapper" test -s "$d/db-check.sh"
db_check 1 'error: unknown command "check"'
check "db-check, older image: fails" [ "$rc" = 1 ]
check "db-check, older image: says what to do" bash -c "grep -q 'older than this compose file' '$d/out' && grep -q 'API_VERSION' '$d/out' && grep -q 'MIGRATIONS_IMAGE' '$d/out'"
db_check 1 'error: this database has migration 2 applied, newer than any migration this release ships'
check "db-check, newer database: the refusal alone" bash -c "[ '$rc' = 1 ] && grep -q 'newer than' '$d/out' && ! grep -q 'older than this compose file' '$d/out'"
db_check 0 ''
check "db-check: passes, with the arguments of the compose command" bash -c "[ '$rc' = 0 ] && [ \"\$(cat '$d/args')\" = '-path=/migrations -database postgres://h/db check' ]"

# openctem relay-command: the address it prints is the one published.
d="$(mktemp -d "$root/f.XXXXXX")"
cp -R "$src/lib" "$src/openctem" "$d/"
cp "$src"/docker-compose*.yml "$d/"
mkdir -p "$d/bin"
printf '%s\n' '#!/bin/sh' 'case "$*" in *"signer pubkey"*) echo "public_key: k" ;; *bootstrap-admin*) echo "$*" ;; esac' >"$d/bin/docker"
chmod +x "$d/bin/docker"
relay_url() { # relay_url <.env line>...
	printf '%s\n' OPENCTEM_HOSTNAME=ctem.example.test "$@" >"$d/.env"
	PATH="$d/bin:$PATH" bash "$d/openctem" relay-command >"$d/out" 2>&1 || true
	sed -n 's/.*-api-url \([^ ]*\).*/\1/p' "$d/out"
}
check "relay-command: port 443 is not written" [ "$(relay_url GATEWAY_HTTPS_PORT=443)" = https://ctem.example.test ]
check "relay-command: another published port is kept" [ "$(relay_url GATEWAY_HTTPS_PORT=9443)" = https://ctem.example.test:9443 ]
check "relay-command: the public URL wins" [ "$(relay_url OPENCTEM_PUBLIC_URL=https://front.example.test:8444)" = https://front.example.test:8444 ]

# openctem relay-command on a running install. api has a fixed address, so a
# one-off "compose run" of it fails there ("Address already in use"): the
# running container is used.
relay_docker() { # relay_docker <api: up|down> <signer: ok|broken>
	cat >"$d/bin/docker" <<EOS
#!/bin/sh
case "\$*" in
*"signer pubkey"*) [ $2 = ok ] || exit 1; echo "public_key: k" ;;
*" ps "*) [ $1 = up ] && echo api; exit 0 ;;
*" exec "*bootstrap-admin*) echo "block via exec: \$*" ;;
*" run "*bootstrap-admin*) [ $1 = down ] || { echo "Address already in use" >&2; exit 1; }; echo "block via run: \$*" ;;
esac
EOS
	rc=0
	PATH="$d/bin:$PATH" bash "$d/openctem" relay-command >"$d/out" 2>&1 || rc=$?
}
printf '%s\n' OPENCTEM_HOSTNAME=ctem.example.test >"$d/.env"
relay_docker up ok
check "relay-command: a running install gets the block from the api container" \
	bash -c "[ '$rc' = 0 ] && grep -q '^block via exec: compose exec -T api /app/bootstrap-admin sensor-token' '$d/out'"
relay_docker down ok
check "relay-command: with api stopped a one-off container is used" \
	bash -c "[ '$rc' = 0 ] && grep -q '^block via run: ' '$d/out'"
relay_docker up broken
check "relay-command: an unreadable signer key says so" \
	bash -c "[ '$rc' != 0 ] && grep -q 'could not read the job signer' '$d/out'"

echo "${pass} passed, ${failed} failed"
[ "$failed" -eq 0 ]
