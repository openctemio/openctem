#!/usr/bin/env bash
# backup.sh — backups and restore for the Compose deployment (this directory).
#
#   ./backup.sh                 back up now (run it daily from cron or a systemd timer)
#   ./backup.sh verify          restore the newest backup into a throwaway Postgres
#                               and compare row counts with the running database
#   ./backup.sh restore <dir> --yes
#                               restore a backup over the running stack (stops the gateway, web, console,
#                               api and the job signer when it runs, restores, starts them again).
#                               The dump is restored into a new database that then takes the
#                               running one's name; the previous database is kept as
#                               <DB_NAME>_pre_restore_<UTC time> until you drop it.
#
# What one backup holds, under $BACKUP_DIR/<UTC time>/ (directory 0700, files 0600):
#   openctem.dump        pg_dump -Fc of the database (the bundled one, or the one
#                        DB_HOST names), checked with pg_restore --list
#   api-data.tar.gz      the api-data volume: uploaded attachments and evidence
#   gateway-data.tar.gz  the gateway's certificates and internal CA (TLS mode
#                        internal: every sensor trusts that CA; losing it means
#                        re-configuring every sensor)
#   signer-keys.tar.gz,  the job-signer volumes, when the signer overlay created them
#   signer-state.tar.gz  (losing signer-state lets sequence numbers repeat)
#   env.tar.gz           the .env with every secret, in its own archive
#                        (APP_ENCRYPTION_KEY decrypts the stored credentials: a
#                        database dump without it is unusable, and with it the
#                        backup is as sensitive as the database itself)
#   VERSION              OPENCTEM_VERSION of the stack that was backed up
#
# Encryption is an option, off at first: ./openctem backup-encryption on
# (or the installer's question) encrypts new backups with the recovery
# passphrase. Every file above except VERSION is then written as <name>.age,
# encrypted as it is produced: no plaintext copy ever reaches the disk, also
# when a run fails or is killed. The backup also holds KEY, the secret key
# sealed to the passphrase, so the backup and the passphrase are all a restore
# needs; verify and restore ask for it, or read the first line of
# --passphrase-file FILE. Without encryption the files are readable by whoever
# can read the directory: keep it in a protected place.
#
# A key of your own instead: set BACKUP_AGE_RECIPIENT to an age public key
# (age1...) or to the path of an age recipients file. It wins over the option,
# needs the age command on this host, and verify and restore then need
# BACKUP_AGE_IDENTITY (path of the age identity file, which should not live
# here).
#
# Backups land on this host. They protect against a bad upgrade or deleted data,
# not against losing the host: copy $BACKUP_DIR elsewhere, and run
# `./backup.sh verify` regularly (monthly at least) to prove a restore works.
#
# Settings (environment): BACKUP_DIR (default ./backups), KEEP (number of
# backups kept, default 14), BACKUP_STATUS_DIR (status file the API's Health page
# reads, default ./backup-status; compose mounts the same variable), METRICS_TEXTFILE_DIR (node-exporter textfile
# directory; writes openctem_backup.prom for the BackupStale/BackupFailed alerts
# of deploy/observability), COMPOSE_FILE / COMPOSE_PROJECT_NAME as for docker compose.
set -euo pipefail
umask 077

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"
dc() { docker compose "$@"; }
project="$(dc config --format json | sed -n 's/^ *"name": *"\([^"]*\)".*/\1/p' | sed -n 1p)"
project="${project:-openctem}"

env_get() { # value of a .env variable (no expansion; empty when absent)
	[ -f .env ] || return 0
	sed -n "s/^${1}=\(.*\)$/\1/p" .env | tail -1 | sed -e 's/[[:space:]]*#.*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}
db_name="$(env_get DB_NAME)"
db_name="${db_name:-openctem}"
db_super="$(env_get DB_SUPERUSER)"
[ -n "$db_super" ] || db_super="$(env_get DB_USER)"
db_super="${db_super:-openctem}"
# Both names go into SQL (quoted identifiers and literals): plain names only.
for n in "$db_name" "$db_super"; do
	[[ "$n" =~ ^[A-Za-z_][A-Za-z0-9_]{0,40}$ ]] || { echo "backup: DB_NAME and DB_SUPERUSER must be plain names (letters, digits, _), got: ${n}" >&2; exit 1; }
done

BACKUP_DIR="${BACKUP_DIR:-${here}/backups}"
KEEP="${KEEP:-14}"
HELPER_IMAGE="${HELPER_IMAGE:-$(dc config --images postgres 2>/dev/null | sed -n 1p)}"
HELPER_IMAGE="${HELPER_IMAGE:-postgres:17}"

log() { printf '%s backup: %s\n' "$(date -u +%FT%TZ)" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

# The database the installation uses: the bundled postgres service, or the one
# DB_HOST names. The host is read from the resolved compose file (the db-roles
# job's connection), so the shell, .env and override files all count.
db_host="$(dc config --format json 2>/dev/null | sed -n 's/^ *"PGHOST": *"\([^"]*\)".*/\1/p' | sed -n 1p)"
[ -n "$db_host" ] || db_host="${DB_HOST-$(env_get DB_HOST)}"
db_host="${db_host:-postgres}"

# An external database is reached from a container of the db-roles job, which
# has its host, port, TLS mode and superuser. The tools run in it with docker
# exec, whose output no container log keeps (a dump must not reach the disk
# unencrypted).
db_tools=""
db_tools_start() {
	[ "$db_host" != postgres ] || return 0
	db_tools="${project}-db-tools-$$"
	log "the database is on ${db_host} (DB_HOST)"
	dc run -d --rm --no-deps --name "$db_tools" --entrypoint sleep db-roles 86400 </dev/null >/dev/null
}
db_tools_stop() { [ -z "$db_tools" ] || docker rm -f "$db_tools" >/dev/null 2>&1 || true; }
db_exec() { # db_exec <pg_dump|pg_restore|psql> args...: on that database (stdin passed through)
	if [ -n "$db_tools" ]; then docker exec -i "$db_tools" "$@"; else dc exec -T -e PGOPTIONS="$quiet_options" postgres "$@"; fi
}
# A backup's copies are slow by nature and stay out of the bundled database's
# slow-statement log. Not asked of another database (DB_HOST): it takes a
# superuser to change, and a refused option would refuse the connection.
quiet_options="-c log_min_duration_statement=-1"
admin_sql() { db_exec psql -U "$db_super" -d postgres -v ON_ERROR_STOP=1 -qX "$@" </dev/null; }

be_dir="$(env_get BACKUP_SECRETS_DIR)"
be_dir="${be_dir:-./backup-secrets}"
[[ "$be_dir" == /* ]] || be_dir="${here}/${be_dir#./}"
# shellcheck source-path=SCRIPTDIR source=lib/backup-encryption.sh
. "$here/lib/backup-encryption.sh"

# How this run writes: own (BACKUP_AGE_RECIPIENT, with the age command of this
# host), passphrase (the option; seal_to is its public key) or empty (plain).
seal_mode="" seal_to=""
choose_seal() {
	if [ -n "${BACKUP_AGE_RECIPIENT:-}" ]; then
		command -v age >/dev/null || die "BACKUP_AGE_RECIPIENT is set but the age command is not installed"
		[ -f "$BACKUP_AGE_RECIPIENT" ] || [[ "$BACKUP_AGE_RECIPIENT" == age1* ]] || die "BACKUP_AGE_RECIPIENT is neither an age public key (age1...) nor an existing recipients file"
		seal_mode=own
	elif be_is_on; then
		seal_to="$(be_recipient "$(be_file)")"
		[ -n "$seal_to" ] || die "$(be_file) holds no key: run ./openctem backup-encryption on (or off). Nothing was backed up"
		be_find_image
		seal_mode=passphrase
	fi
}
sink() { # sink <file>: stdin to <file>.age when encrypting (the plaintext never touches the disk, so a killed run leaves none), else to <file>
	case "$seal_mode" in
	own) if [ -f "$BACKUP_AGE_RECIPIENT" ]; then age -R "$BACKUP_AGE_RECIPIENT"; else age -r "$BACKUP_AGE_RECIPIENT"; fi >"$1.age" ;;
	passphrase) be_run seal -recipient "$seal_to" >"$1.age" ;;
	*) cat >"$1" ;;
	esac
}
unseal() { # unseal <base>: plaintext of <base> (or <base>.age) on stdout; use in a pipeline (pipefail)
	if [ ! -f "$1.age" ]; then
		cat "$1"
	elif [ -n "${BACKUP_AGE_IDENTITY:-}" ]; then
		age -d -i "$BACKUP_AGE_IDENTITY" "$1.age"
	else
		be_unseal "$(dirname "$1")/KEY" "$1.age"
	fi
}
have_file() { [ -s "$1" ] || [ -s "$1.age" ]; }
# open_backup <backup dir> <passphrase file>: get what decrypts it, and refuse
# early when it does not open.
open_backup() {
	local first
	first="$(find "$1" -maxdepth 1 -name '*.age' -size +0 | sort | sed -n 1p)"
	[ -n "$first" ] || return 0
	if [ -n "${BACKUP_AGE_IDENTITY:-}" ] || [ ! -f "$1/KEY" ]; then
		[ -n "${BACKUP_AGE_IDENTITY:-}" ] && [ -f "$BACKUP_AGE_IDENTITY" ] || die "$1 is encrypted with your own age key: set BACKUP_AGE_IDENTITY to your age identity file"
		command -v age >/dev/null || die "the age command is not installed"
		return 0
	fi
	be_find_image
	if [ -n "$2" ]; then
		be_passphrase_from_file "$2"
	elif [ -t 0 ]; then
		be_ask_passphrase "Recovery passphrase of this backup"
	else
		die "$1 is encrypted, and there is no terminal to ask for the recovery passphrase: give it with --passphrase-file FILE"
	fi
	[ -n "$be_pass" ] || die "the passphrase is empty"
	# Encrypting nothing to its key and opening that checks the passphrase
	# without reading a large file.
	be_run seal -recipient "$(be_recipient "$1/KEY")" </dev/null | be_unseal "$1/KEY" - >/dev/null || die "the passphrase does not open $1 (above). Nothing was changed"
}
check_archives() { # check_archives <backup dir>: every volume archive and the .env read to their end
	local v
	for v in api-data gateway-data signer-keys signer-state env; do
		have_file "$1/${v}.tar.gz" || continue
		unseal "$1/${v}.tar.gz" | gzip -t || die "${v}.tar.gz is damaged. Nothing was changed"
	done
}

STATUS_DIR="${BACKUP_STATUS_DIR:-${here}/backup-status}"

metrics() { # metrics <exit code>: the series deploy/observability alerts on
	# Written to METRICS_TEXTFILE_DIR (node-exporter) when set, and always to
	# the status directory the API container mounts read-only: its Health page
	# reads the last success time from there (SYSTEM_BACKUP_STATUS_FILE).
	local dir f last=""
	unwritten=""
	mkdir -p "$STATUS_DIR" || true
	[ ! -O "$STATUS_DIR" ] || chmod 0755 "$STATUS_DIR" || true
	for dir in "${METRICS_TEXTFILE_DIR:-}" "$STATUS_DIR"; do
		[ -n "$dir" ] || continue
		f="${dir}/openctem_backup.prom"
		last="$(awk '/^openctem_backup_last_success_timestamp_seconds /{print $2}' "$f" 2>/dev/null || true)"
		[ "$1" = 0 ] && last="$(date +%s)"
		{
			echo "# HELP openctem_backup_last_exit_code Exit code of the last backup run (0 = success)."
			echo "# TYPE openctem_backup_last_exit_code gauge"
			echo "openctem_backup_last_exit_code $1"
			if [ -n "$last" ]; then
				echo "# HELP openctem_backup_last_success_timestamp_seconds Time of the last successful backup."
				echo "# TYPE openctem_backup_last_success_timestamp_seconds gauge"
				echo "openctem_backup_last_success_timestamp_seconds ${last}"
			fi
		} >"${f}.tmp" && chmod 0644 "${f}.tmp" && mv "${f}.tmp" "$f" || unwritten="${unwritten} ${dir}"
	done
	[ -z "$unwritten" ]
}

volume_tar() { # volume_tar <volume> <out.tar.gz>
	docker run --rm --network none -v "${project}_$1:/v:ro" "$HELPER_IMAGE" tar -C /v -czf - . | sink "$2"
}

# backup_ended: the EXIT trap of a backup until it is complete, so every way
# out is recorded: a failed step, a refusal (die), a signal.
partial="" # the backup directory while files are being written to it
backup_ended() {
	db_tools_stop
	# No plaintext may stay behind when encryption is on. First, and whatever
	# happens to the status file.
	[ -z "$partial" ] || [ -z "$seal_mode" ] || find "$partial" -type f ! -name "*.age" ! -name VERSION ! -name KEY -delete || true
	metrics 1 || true
	log "FAILED${partial:+; partial backup left in ${partial}}"
}

do_backup() {
	local ts dir how="not encrypted"
	trap backup_ended EXIT
	choose_seal
	[ -z "$seal_mode" ] || how="encrypted"
	ts="$(date -u +%Y%m%dT%H%M%SZ)"
	dir="${BACKUP_DIR}/${ts}"
	mkdir -p "$dir"
	partial="$dir"
	chmod 0700 "$BACKUP_DIR" "$dir"
	[ "$seal_mode" != passphrase ] || cp "$(be_file)" "${dir}/KEY"

	log "database ${db_name} -> ${dir}/openctem.dump"
	# The archive is checked with pg_restore --list on the way through (tee -p:
	# pg_restore stops reading after the table of contents). Its table of
	# contents must also list our tables: an empty or foreign database dumps
	# without error.
	local check="${dir}/.dump-check" toc="${dir}/.dump-toc"
	db_tools_start
	db_exec pg_dump -U "$db_super" -d "$db_name" -Fc --no-owner </dev/null |
		tee -p >({ docker run --rm -i --network none "$HELPER_IMAGE" pg_restore --list >"$toc" 2>/dev/null && echo ok || echo bad; } >"$check") |
		sink "${dir}/openctem.dump"
	db_tools_stop
	for _ in $(seq 1 60); do [ -s "$check" ] && break; sleep 1; done
	[ "$(cat "$check" 2>/dev/null)" = ok ] || die "the database dump is not a readable pg_dump archive"
	grep -q ' TABLE DATA public tenants ' "$toc" || die "the dump of database ${db_name} on ${db_host} holds no OpenCTEM data (no tenants table): check DB_HOST and DB_NAME in .env"
	find "$check" "$toc" -delete
	log "volume api-data"
	volume_tar api-data "${dir}/api-data.tar.gz"
	log "volume gateway-data"
	volume_tar gateway-data "${dir}/gateway-data.tar.gz"
	for v in signer-keys signer-state; do
		if docker volume inspect "${project}_${v}" >/dev/null 2>&1; then
			log "volume ${v}"
			volume_tar "$v" "${dir}/${v}.tar.gz"
		fi
	done
	if [ -f .env ]; then tar -C "$here" -czf - .env | sink "${dir}/env.tar.gz"; fi
	env_get OPENCTEM_VERSION >"${dir}/VERSION"
	chmod 0600 "${dir}"/*
	partial=""

	# Retention: keep the newest $KEEP backups.
	local n=0 old
	for old in $(find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name '20*Z' | sort -r); do
		n=$((n + 1))
		[ "$n" -le "$KEEP" ] && continue
		log "retention: removing ${old}"
		find "$old" -mindepth 1 -delete && rmdir "$old"
	done
	local d
	if ! metrics 0; then
		log "WARNING: the backup is good, only its status could not be written, so the Health page and the backup alerts do not see this run. Fix once:"
		for d in $unwritten; do
			log "    sudo chown -R $(id -u):$(id -g) '${d}'"
		done
	fi
	trap - EXIT
	log "OK ${dir} ($(du -sh "$dir" | cut -f1), ${how})"
}

newest() { find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name '20*Z' | sort | tail -1; }

# Row counts of every table, as "table count" lines, sorted.
count_sql="SELECT format('%s %s', c.relname, (xpath('/row/n/text()', query_to_xml(format('SELECT count(*) AS n FROM %I.%I', n.nspname, c.relname), false, true, '')))[1]::text) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind = 'r' AND n.nspname = 'public' ORDER BY 1"

do_verify() {
	local dir="$1"
	dir="${dir:-$(newest)}"
	[ -n "$dir" ] && have_file "${dir}/openctem.dump" || die "no backup found in ${BACKUP_DIR}"
	open_backup "$dir" "$pass_file"
	name="openctem-restore-check-$$"
	log "restoring ${dir}/openctem.dump into a throwaway Postgres (${name})"
	docker run -d --name "$name" --network none -e POSTGRES_PASSWORD=check -e POSTGRES_DB=check "$HELPER_IMAGE" >/dev/null
	trap 'docker rm -f "$name" >/dev/null 2>&1 || true; db_tools_stop' EXIT
	for _ in $(seq 1 60); do docker exec "$name" pg_isready -U postgres -q 2>/dev/null && break; sleep 1; done
	sleep 2
	unseal "${dir}/openctem.dump" | docker exec -i "$name" pg_restore -U postgres -d check --no-owner --no-privileges --exit-on-error
	docker exec "$name" psql -U postgres -d check -qtAX -c "$count_sql" >"${BACKUP_DIR}/.verify-restored"
	db_tools_start
	db_exec psql -U "$db_super" -d "$db_name" -qtAX -c "$count_sql" </dev/null >"${BACKUP_DIR}/.verify-live"
	local tables
	tables="$(wc -l <"${BACKUP_DIR}/.verify-restored")"
	grep -q '^tenants ' "${BACKUP_DIR}/.verify-restored" || die "this backup holds no OpenCTEM data (no tenants table among its ${tables})"
	# Rows written since the backup make live counts differ; report, do not fail.
	if diff -q "${BACKUP_DIR}/.verify-live" "${BACKUP_DIR}/.verify-restored" >/dev/null; then
		log "verify OK: ${tables} tables restored, every row count equals the running database"
	else
		log "verify OK: ${tables} tables restored; row counts that differ from the running database (changes since the backup):"
		{ diff "${BACKUP_DIR}/.verify-live" "${BACKUP_DIR}/.verify-restored" || true; } | sed -n 's/^[<>] /  /p' | sed -n 1,40p
	fi
	for v in api-data gateway-data signer-keys signer-state; do
		if ! have_file "${dir}/${v}.tar.gz"; then
			case "$v" in api-data | gateway-data) die "${v}.tar.gz is missing" ;; *) continue ;; esac
		fi
		unseal "${dir}/${v}.tar.gz" | gzip -t || die "${v}.tar.gz is corrupt"
	done
	log "volume archives OK"
	find "${BACKUP_DIR}/.verify-restored" "${BACKUP_DIR}/.verify-live" -delete
}

do_restore() {
	local dir="$1"
	[ -n "$assume_yes" ] || die "restore replaces the database and volumes of the running stack; rerun with --yes"
	have_file "${dir}/openctem.dump" || die "${dir} is not a backup"
	open_backup "$dir" "$pass_file"
	check_archives "$dir"
	if [ -f "${dir}/VERSION" ] && [ "$(cat "${dir}/VERSION")" != "$(env_get OPENCTEM_VERSION)" ]; then
		log "WARNING: the backup was taken on $(cat "${dir}/VERSION"); the stack runs $(env_get OPENCTEM_VERSION)."
		log "         Restore with the backup's OPENCTEM_VERSION, then upgrade (migrations run on start)."
	fi
	# The job signer writes its key and sequence state: it is stopped before
	# its volumes are replaced (dc up -d starts it again).
	local services="gateway web console api"
	if dc ps --services --status running 2>/dev/null | grep -x signer >/dev/null; then
		services="${services} signer"
	fi
	log "stopping ${services}"
	# shellcheck disable=SC2086 # a list of service names
	dc stop ${services}
	# The dump goes into a new database, which then takes the running one's
	# name. pg_restore --clean over the running database fails on partitioned
	# tables (a partition's inherited primary key cannot be dropped on its
	# own), and it would leave tables the dump does not know about. A failed
	# restore leaves the running database as it was.
	local stage="${db_name}_restoring" old
	old="${db_name}_pre_restore_$(date -u +%Y%m%dT%H%M%SZ)"
	trap db_tools_stop EXIT
	db_tools_start
	log "restoring the database into ${stage}"
	admin_sql -c "DROP DATABASE IF EXISTS \"${stage}\"" -c "CREATE DATABASE \"${stage}\" OWNER \"${db_super}\""
	if ! unseal "${dir}/openctem.dump" | db_exec pg_restore -U "$db_super" -d "$stage" --no-owner --exit-on-error; then
		admin_sql -c "DROP DATABASE IF EXISTS \"${stage}\"" || true
		log "starting the stack again on the unchanged database"
		dc up -d || true
		die "pg_restore failed; the running database ${db_name} was not changed"
	fi
	if [ "$(db_exec psql -U "$db_super" -d "$stage" -qtAX -c "SELECT CASE WHEN to_regclass('public.tenants') IS NULL THEN 'no' ELSE 'yes' END" </dev/null)" != yes ]; then
		admin_sql -c "DROP DATABASE IF EXISTS \"${stage}\"" || true
		log "starting the stack again on the unchanged database"
		dc up -d || true
		die "this backup holds no OpenCTEM data (no tenants table); the running database ${db_name} was not changed"
	fi
	# A backup of a newer release is refused before it replaces anything: the
	# db-roles job below must not re-grant rights on it.
	if ! DB_NAME="$stage" dc run --rm --no-deps -T db-check </dev/null; then
		admin_sql -c "DROP DATABASE IF EXISTS \"${stage}\"" || true
		log "starting the stack again on the unchanged database"
		dc up -d || true
		die "the restored database was refused (see above); the running database ${db_name} was not changed"
	fi
	if [ "$(admin_sql -tA -c "SELECT 1 FROM pg_database WHERE datname = '${db_name}'")" = 1 ]; then
		log "keeping the current database as ${old}"
		admin_sql -c "ALTER DATABASE \"${db_name}\" WITH ALLOW_CONNECTIONS false" \
			-c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${db_name}' AND pid <> pg_backend_pid()" \
			-c "ALTER DATABASE \"${db_name}\" RENAME TO \"${old}\"" \
			-c "ALTER DATABASE \"${old}\" WITH ALLOW_CONNECTIONS true" >/dev/null
	fi
	admin_sql -c "ALTER DATABASE \"${stage}\" RENAME TO \"${db_name}\""
	# The least-privilege roles (db-roles) re-grant on the restored schema.
	dc up -d --no-deps db-roles >/dev/null
	for v in api-data gateway-data signer-keys signer-state; do
		have_file "${dir}/${v}.tar.gz" || continue
		log "restoring volume ${v}"
		unseal "${dir}/${v}.tar.gz" | docker run --rm -i --network none -v "${project}_${v}:/v" "$HELPER_IMAGE" \
			sh -c 'find /v -mindepth 1 -delete && tar -C /v -xzf -'
	done
	log "starting the stack"
	dc up -d
	log "restore done; check: docker compose ps, and log in"
	if [ "$(admin_sql -tA -c "SELECT 1 FROM pg_database WHERE datname = '${old}'")" = 1 ]; then
		log "the database from before the restore is kept as ${old}; once the restored stack works, free its space with:"
		local drop="exec postgres psql -U ${db_super}"
		[ "$db_host" = postgres ] || drop="run --rm --no-deps --entrypoint psql db-roles"
		log "  docker compose ${drop} -d postgres -c 'DROP DATABASE \"${old}\"'"
	fi
}

usage() { die "usage: $0 [backup | verify [dir] [--passphrase-file FILE] | restore <dir> --yes [--passphrase-file FILE]]"; }
cmd="${1:-backup}"
[ $# -eq 0 ] || shift
backup_arg="" assume_yes="" pass_file=""
while [ $# -gt 0 ]; do
	case "$1" in
	--yes) assume_yes=1 ;;
	--passphrase-file) [ -n "${2:-}" ] || usage; pass_file="$2"; shift ;;
	-*) usage ;;
	*) [ -z "$backup_arg" ] || usage; backup_arg="$1" ;;
	esac
	shift
done
case "$cmd" in
	backup) [ -z "$backup_arg$assume_yes$pass_file" ] || usage; do_backup ;;
	verify) do_verify "$backup_arg" ;;
	restore) [ -n "$backup_arg" ] || usage; do_restore "$backup_arg" ;;
	*) usage ;;
esac
