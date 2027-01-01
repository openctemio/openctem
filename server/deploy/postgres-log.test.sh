#!/usr/bin/env bash
# What the bundled PostgreSQL writes to its log, on a real server started with
# the settings of docker-compose.yml (needs docker and jq; no compose project,
# no volume, no network): no value of a row or of a parameter, nothing about
# slow statements until PG_LOG_SLOW_MS is set, and nothing from backup.sh.
# Run: bash server/deploy/postgres-log.test.sh
set -euo pipefail
deploy="$(cd "$(dirname "$0")" && pwd)"
image="${PG_TEST_IMAGE:-postgres:17-alpine}"
pg="${PG_LOG_TEST_NAME:-postgres-log-test-$$}"
work="$(mktemp -d)"
real_docker="$(command -v docker)"
pass=0 failed=0
ok() { echo "ok:   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
cleanup() {
	docker rm -f -v "$pg" >/dev/null 2>&1 || true
	find "$work" -delete
}
trap cleanup EXIT

sed 's/^OPENCTEM_VERSION=.*/OPENCTEM_VERSION=v0.0.0/' "$deploy/.env.example" >"$work/env"

# start [extra server flags...]: a server with the compose file's flags, as
# rendered for the current PG_LOG_SLOW_MS. TLS is left out (no certificates here).
start() {
	local flags=() f
	while IFS= read -r -d '' f; do flags+=("$f"); done < <(
		docker compose --env-file "$work/env" -f "$deploy/docker-compose.yml" config --format json |
			jq -j '.services.postgres.command[1:] as $c | range(0; $c | length; 2) as $i | select($c[$i+1] | startswith("ssl") | not) | "-c\u0000\($c[$i+1])\u0000"'
	)
	[ "${#flags[@]}" -gt 0 ] || { echo "no server flags in the compose file" >&2; exit 1; }
	docker rm -f -v "$pg" >/dev/null 2>&1 || true
	# shared_buffers of the compose file is sized for a real host.
	docker run -d --name "$pg" --network none -e POSTGRES_USER=openctem -e POSTGRES_PASSWORD=x -e POSTGRES_DB=openctem \
		"$image" postgres "${flags[@]}" -c shared_buffers=64MB "$@" >/dev/null
	# The image restarts the server once after initdb: wait for the TCP one.
	for _ in $(seq 1 90); do docker exec "$pg" pg_isready -h 127.0.0.1 -U openctem -d openctem -q 2>/dev/null && return 0; sleep 1; done
	echo "the server did not start" >&2
	docker logs "$pg" 2>&1 | tail -20 >&2
	exit 1
}
sql() { docker exec -i "$pg" psql -h 127.0.0.1 -U openctem -d openctem -qtAX "$@"; }
logged() { sleep 1; docker logs "$pg" >"$work/log" 2>&1; }
in_log() { grep -q -- "$1" "$work/log"; }

# 1. The default: errors carry no values, slow statements are not logged.
unset PG_LOG_SLOW_MS
start
sql <<'SQL'
CREATE TABLE u (email text PRIMARY KEY);
INSERT INTO u VALUES ('dup-marker@example.com');
SQL
sql >/dev/null 2>&1 <<'SQL' || true
INSERT INTO u VALUES ($1) \bind 'dup-marker@example.com' \g
SQL
echo "SELECT pg_sleep(3), 'default_slow_statement'" | sql >/dev/null
logged
in_log 'duplicate key value violates unique constraint' && ok "the failed statement is logged" || bad "the failed statement is not in the log"
in_log 'dup-marker' && bad "the log holds the row value of a failed statement" || ok "a failed statement leaves no row value"
grep -q ' openctem psql 23505 ERROR: ' "$work/log" && ok "the line names the role, the application and the error code" || bad "line prefix: $(grep -m1 'ERROR:' "$work/log" | sed 's/ERROR:.*/ERROR:/')"
in_log 'default_slow_statement' && bad "a slow statement is logged by default" || ok "no slow-statement line by default"

# 2. PG_LOG_SLOW_MS=2000: the statement is logged, its values are not.
export PG_LOG_SLOW_MS=2000
start
sql >/dev/null <<'SQL'
SELECT pg_sleep(3), length($1) \bind 'slow-marker-value' \g
SQL
logged
grep -q 'duration: .*pg_sleep(3), length(\$1)' "$work/log" && ok "a 3 second statement is logged at PG_LOG_SLOW_MS=2000" || bad "no slow-statement line"
in_log 'slow-marker-value' && bad "the slow line holds the parameter" || ok "the slow line leaves the parameter out"

# 3. backup.sh writes no statement, even with every statement being logged.
export PG_LOG_SLOW_MS=0
start
sql -c "CREATE TABLE tenants (id int)" -c "INSERT INTO tenants VALUES (1)"
mkdir -p "$work/bin" "$work/deploy"
cp "$deploy/backup.sh" "$work/deploy/"
cp -R "$deploy/lib" "$deploy/openctem" "$work/deploy/"
printf 'DB_NAME=openctem\nOPENCTEM_VERSION=v9\n' >"$work/deploy/.env"
# `docker compose exec postgres` goes to the server above; volumes are not read.
cat >"$work/bin/docker" <<STUB
#!/usr/bin/env bash
if [ "\$1" = compose ]; then
	shift
	case "\$1" in
	exec)
		shift
		opts=()
		while [ "\$1" = -T ] || [ "\$1" = -e ]; do
			[ "\$1" = -T ] || { opts+=(-e "\$2"); shift; }
			shift
		done
		shift
		exec "$real_docker" exec -i \${opts[@]+"\${opts[@]}"} "$pg" "\$@" ;;
	config) [ "\${2:-}" = --images ] && echo "$image" || echo '  "name": "pglogtest",' ;;
	esac
	exit 0
fi
case "\$*" in
volume\ *) exit 1 ;;
run\ *pg_restore*) exec "$real_docker" "\$@" ;;
run\ *) echo volume | gzip ;;
*) exec "$real_docker" "\$@" ;;
esac
STUB
chmod +x "$work/bin/docker"
logged
before="$(wc -l <"$work/log")"
if (cd "$work/deploy" && env PATH="$work/bin:$PATH" BACKUP_DIR="$work/backups" BACKUP_STATUS_DIR="$work/status" bash ./backup.sh backup) >"$work/out" 2>&1; then
	ok "backup.sh backs up"
else
	bad "backup failed: $(tail -5 "$work/out")"
fi
logged
lines="$(tail -n "+$((before + 1))" "$work/log" | grep -c 'duration:\|statement:' || true)"
[ "$lines" = 0 ] && ok "a backup writes no statement to the log" || bad "a backup wrote $lines statement lines"
echo "SELECT 'control_statement'" | sql >/dev/null
logged
in_log 'control_statement' && ok "other sessions are still logged" || bad "control statement not logged"

echo "passed: $pass failed: $failed"
[ "$failed" = 0 ]
