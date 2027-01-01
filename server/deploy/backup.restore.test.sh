#!/usr/bin/env bash
# Restore test for backup.sh against a real Postgres (needs docker; no compose
# project, no volume). `docker compose exec -T postgres ...` is sent to a
# throwaway Postgres container; every other compose call is a no-op.
# With Go on the host, an encrypted backup is restored too, by the real
# recovery-kit command (built from source; the API image has the same).
# KIT_TEST_IMAGE=<API image> runs the one in that image instead, turned on with
# ./openctem backup-encryption and with the flags a real installation uses.
# The schema has a partitioned table with a default partition, an inherited
# primary key, an index on the parent and a foreign key: what made
# pg_restore --clean over the running database fail.
# Run: bash server/deploy/backup.restore.test.sh
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)/backup.sh"
image="${PG_TEST_IMAGE:-postgres:17-alpine}"
pg="backup-restore-test-$$"
work="$(mktemp -d)"
pass=0 failed=0
ok() { echo "ok:   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
cleanup() { docker rm -f "$pg" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$pg" --network none -e POSTGRES_USER=openctem -e POSTGRES_PASSWORD=x -e POSTGRES_DB=openctem "$image" >/dev/null
for _ in $(seq 1 60); do docker exec "$pg" pg_isready -U openctem -d openctem -q 2>/dev/null && break; sleep 1; done
sleep 2
sql() { docker exec -i "$pg" psql -U openctem -d "${DB:-openctem}" -v ON_ERROR_STOP=1 -qtAX "$@"; }

sql <<'SQL'
CREATE TABLE tenants (id int);
CREATE TABLE assets (id uuid PRIMARY KEY);
CREATE TABLE asset_change_events (
	id uuid NOT NULL, tenant_id uuid NOT NULL, asset_id uuid REFERENCES assets (id),
	occurred_at timestamptz NOT NULL, kind text CHECK (kind <> ''),
	PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);
CREATE TABLE asset_change_events_2026_11 PARTITION OF asset_change_events FOR VALUES FROM ('2026-11-01') TO ('2026-12-01');
CREATE TABLE asset_change_events_default PARTITION OF asset_change_events DEFAULT;
CREATE INDEX ON asset_change_events (tenant_id, occurred_at);
INSERT INTO assets VALUES (gen_random_uuid());
INSERT INTO asset_change_events SELECT gen_random_uuid(), gen_random_uuid(), id, '2026-11-15', 'in-range' FROM assets;
INSERT INTO asset_change_events SELECT gen_random_uuid(), gen_random_uuid(), id, '2020-01-01', 'default' FROM assets;
SQL

# A backup directory holding only the dump (volume archives are optional to restore).
bdir="$work/backups/20260101T000000Z"
mkdir -p "$bdir" "$work/bin" "$work/deploy"
docker exec "$pg" pg_dump -U openctem -d openctem -Fc --no-owner >"$bdir/openctem.dump"
cp "$bdir/openctem.dump" "$work/whole.dump"
cp "$src" "$work/deploy/backup.sh"
cp -R "$(dirname "$src")/lib" "$(dirname "$src")/openctem" "$work/deploy/"
printf 'DB_NAME=openctem\nOPENCTEM_VERSION=v9\n' >"$work/deploy/.env"
real_docker="$(command -v docker)"
cat >"$work/bin/docker" <<STUB
#!/usr/bin/env bash
if [ "\$1" = exec ] && [[ "\$3" == *-db-tools-* ]]; then echo "\$4" >>"$work/external.log"; shift 3; exec "$real_docker" exec -i "$pg" "\$@"; fi
if [ "\$1" = rm ] && [[ "\$3" == *-db-tools-* ]]; then exit 0; fi
if [ "\$1" = compose ]; then
	shift
	case "\$1" in
	run) case "\$*" in *"--entrypoint sleep db-roles"*) ;; *db-check) echo "\${DB_NAME:-}" >>"$work/db-check.log"; [ ! -e "$work/db-check-refuses" ] || exit 1 ;; esac ;;
	exec) shift; while [ "\$1" = -T ] || [ "\$1" = -e ]; do [ "\$1" = -T ] || shift; shift; done; shift; exec "$real_docker" exec -i "$pg" "\$@" ;;
	config) case "\$*" in *recovery-kit) echo "${KIT_TEST_IMAGE:-kit-image}"; exit ;; esac; [ "\${2:-}" = --images ] && echo "$image" || echo '  "name": "restoretest",' ;;
	esac
	exit 0
fi
case "\$*" in
*"--entrypoint /app/recovery-kit"*)
	[ -z "${KIT_TEST_IMAGE:-}" ] || exec "$real_docker" "\$@"
	while [ "\$1" != kit-image ]; do shift; done
	shift
	OPENCTEM_TEST_AS_RECOVERY_KIT=1 exec "$work/kit" "\$@" ;;
esac
exec "$real_docker" "\$@"
STUB
chmod +x "$work/bin/docker"
restore() { (cd "$work/deploy" && env PATH="$work/bin:$PATH" BACKUP_DIR="$work/backups" bash ./backup.sh restore "$bdir" --yes "$@") >"$work/out" 2>&1; }

# Changes after the backup: the restore must undo them.
sql -c "DELETE FROM asset_change_events WHERE kind = 'default'" -c "CREATE TABLE added_after_backup (x int)"

# 1. the restore succeeds on a database with partitioned tables.
if restore; then ok "restore over a database with partitioned tables succeeds"; else bad "restore failed: $(tail -5 "$work/out")"; fi
[ "$(sql -c "SELECT count(*) FROM asset_change_events")" = 2 ] && ok "rows of every partition are back" || bad "row count after restore: $(sql -c 'SELECT count(*) FROM asset_change_events')"
[ "$(sql -c "SELECT count(*) FROM asset_change_events_default")" = 1 ] && ok "the default partition is restored" || bad "default partition rows"
[ -z "$(sql -c "SELECT 1 FROM pg_class WHERE relname = 'added_after_backup'")" ] && ok "a table the backup does not have is gone" || bad "added_after_backup survived the restore"
old="$(sql -c "SELECT datname FROM pg_database WHERE datname LIKE 'openctem_pre_restore_%'")"
[ -n "$old" ] && [ "$(DB="$old" sql -c "SELECT count(*) FROM asset_change_events")" = 1 ] && ok "the previous database is kept as ${old}" || bad "previous database not kept: [$old]"
grep -q "DROP DATABASE \"${old}\"" "$work/out" && ok "the output says how to drop the previous database" || bad "no drop hint: $(tail -3 "$work/out")"
[ -z "$(sql -c "SELECT 1 FROM pg_database WHERE datname = 'openctem_restoring'")" ] && ok "no staging database is left" || bad "openctem_restoring left behind"

# 1b. a dump the release's check refuses (db-check: a newer release's) is not
# swapped in: the running database is unchanged and db-roles never runs on it.
grep -qx openctem_restoring "$work/db-check.log" && ok "the restored database is checked before it is swapped in" || bad "db-check ran against: [$(cat "$work/db-check.log" 2>/dev/null)]"
sql -c "CREATE TABLE kept_when_refused (x int)"
: >"$work/db-check-refuses"
if restore; then bad "a refused dump was restored"; else ok "a refused dump is not restored"; fi
grep -q "was not changed" "$work/out" && ok "the refusal says the running database was not changed" || bad "refusal message: $(tail -3 "$work/out")"
[ -n "$(sql -c "SELECT 1 FROM pg_class WHERE relname = 'kept_when_refused'")" ] && ok "the running database is untouched after a refusal" || bad "the running database was replaced"
[ -z "$(sql -c "SELECT 1 FROM pg_database WHERE datname = 'openctem_restoring'")" ] && ok "a refused restore removes its staging database" || bad "staging database left after a refusal"
find "$work/db-check-refuses" -delete
sql -c "DROP TABLE kept_when_refused"

# 1c. a database outside the compose file (DB_HOST): the same restore, through
# the client of the db-roles job.
printf 'DB_HOST=db.example.test\n' >>"$work/deploy/.env"
sql -c "DELETE FROM asset_change_events"
if restore; then ok "external database: restore succeeds"; else bad "external restore: $(tail -5 "$work/out")"; fi
[ "$(sql -c "SELECT count(*) FROM asset_change_events")" = 2 ] && grep -qx pg_restore "$work/external.log" && ok "external database: the rows are back, restored through it" || bad "external restore did not use the external client"

# 1d. a dump of a database without our tables replaces nothing.
docker exec "$pg" createdb -U openctem empty
cp "$bdir/openctem.dump" "$work/good.dump"
docker exec "$pg" pg_dump -U openctem -d empty -Fc --no-owner >"$bdir/openctem.dump"
if restore; then bad "an empty dump was restored"; else ok "an empty dump is not restored"; fi
[ "$(sql -c "SELECT count(*) FROM asset_change_events")" = 2 ] && ok "the running database is untouched after an empty dump" || bad "the running database was emptied"
cp "$work/good.dump" "$bdir/openctem.dump"
printf 'DB_NAME=openctem\nOPENCTEM_VERSION=v9\n' >"$work/deploy/.env"

# 2. a broken dump changes nothing.
sql -c "INSERT INTO assets VALUES (gen_random_uuid())"
before="$(sql -c "SELECT count(*) FROM assets")"
head -c 2000 "$bdir/openctem.dump" >"$work/short" && mv "$work/short" "$bdir/openctem.dump"
if restore; then bad "restore of a truncated dump succeeded"; else ok "restore of a truncated dump fails"; fi
grep -q "was not changed" "$work/out" && ok "the failure says the running database was not changed" || bad "failure message: $(tail -3 "$work/out")"
[ "$(sql -c "SELECT count(*) FROM assets")" = "$before" ] && ok "the running database keeps its rows after a failed restore" || bad "running database changed by a failed restore"
[ -z "$(sql -c "SELECT 1 FROM pg_database WHERE datname = 'openctem_restoring'")" ] && ok "a failed restore removes its staging database" || bad "staging database left after a failure"

# 3. the same for an encrypted backup.
if [ -n "${KIT_TEST_IMAGE:-}" ] || (cd "$(dirname "$src")/.." && GOWORK=off go test -c -o "$work/kit" ./internal/tools/recoverykit) 2>"$work/build"; then
	kit() { "$work/bin/docker" run --rm -i --network none --entrypoint /app/recovery-kit "${KIT_TEST_IMAGE:-kit-image}" "$@"; }
	bdir="$work/backups/20260102T000000Z"
	mkdir -p "$bdir"
	printf 'a passphrase of enough length\n' >"$work/pass"
	if (cd "$work/deploy" && PATH="$work/bin:$PATH" bash ./openctem backup-encryption on --passphrase-file "$work/pass") >"$work/out" 2>&1; then
		ok "./openctem backup-encryption on"
	else
		bad "backup-encryption on: $(tail -5 "$work/out")"
	fi
	cp "$work/deploy/backup-secrets/backup_encryption" "$bdir/KEY"
	kit seal -recipient "$(sed -n 's/^# recipient: //p' "$bdir/KEY")" <"$work/whole.dump" >"$bdir/openctem.dump.age"
	sql -c "DELETE FROM asset_change_events"
	if restore --passphrase-file "$work/pass"; then ok "an encrypted backup restores with its passphrase"; else bad "encrypted restore: $(tail -5 "$work/out")"; fi
	[ "$(sql -c "SELECT count(*) FROM asset_change_events")" = 2 ] && ok "encrypted: the rows are back" || bad "encrypted: rows missing"
	sql -c "INSERT INTO assets VALUES (gen_random_uuid())"
	before="$(sql -c "SELECT count(*) FROM assets")"
	head -c "$(($(stat -c %s "$bdir/openctem.dump.age") - 1))" "$bdir/openctem.dump.age" >"$work/short" && mv "$work/short" "$bdir/openctem.dump.age"
	if restore --passphrase-file "$work/pass"; then bad "encrypted: a dump one byte short was restored"; else ok "encrypted: a dump one byte short fails"; fi
	[ "$(sql -c "SELECT count(*) FROM assets")" = "$before" ] && ok "encrypted: the running database keeps its rows after a failed restore" || bad "encrypted: running database changed"
else
	command -v go >/dev/null && bad "building the recovery-kit command: $(tail -3 "$work/build")" || echo "skipped: encrypted restore (no go command)"
fi

# 4. a database name that is not a plain name is refused before any SQL runs.
printf 'DB_NAME=x";DROP DATABASE openctem;--\n' >"$work/deploy/.env"
if restore; then bad "an unsafe DB_NAME was accepted"; else grep -q "must be plain names" "$work/out" && ok "an unsafe DB_NAME is refused" || bad "unsafe DB_NAME: $(tail -3 "$work/out")"; fi

find "$work" -mindepth 1 -delete
rmdir "$work"
echo "passed: $pass failed: $failed"
[ "$failed" = 0 ]
