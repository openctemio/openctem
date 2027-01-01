#!/usr/bin/env bash
# Tests for backup.sh and ./openctem backup-encryption with a stub docker and a
# stub age (no containers, no real keys).
# Run: bash server/deploy/backup.test.sh
# RECOVERY_KIT_CMD names a real recovery-kit command to use in place of the
# stub's pretend one (TestBackupScript_WithTheRealCommand runs it that way).
set -euo pipefail
# Each case says which database it means (in its .env). A DB_HOST of the shell
# that runs these tests (CI sets one) would mean another one to backup.sh.
unset DB_HOST
src="$(cd "$(dirname "$0")" && pwd)/backup.sh"
pass=0 failed=0
ok() { echo "ok:   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }

# fixture: a copy of backup.sh next to a stub bin dir; prints the work dir.
fixture() {
	local d
	d="$(mktemp -d)"
	mkdir -p "$d/bin" "$d/deploy"
	cp "$src" "$d/deploy/backup.sh"
	cp -R "$(dirname "$src")/lib" "$(dirname "$src")/openctem" "$d/deploy/"
	printf 'DB_NAME=openctem\nOPENCTEM_VERSION=v9\nAPP_ENCRYPTION_KEY=secretsecret\n' >"$d/deploy/.env"
	cat >"$d/bin/docker" <<'STUB'
#!/usr/bin/env bash
[ -n "${DOCKER_LOG:-}" ] && echo "$*" >>"$DOCKER_LOG"
# The recovery-kit command of the API image: the real one when named, else a
# pretend one that "encrypts" with base64 and checks the passphrase.
kit() {
	[ -z "${KIT_OLD:-}" ] || { echo "recovery-kit: unknown command" >&2; exit 2; }
	[ -z "${RECOVERY_KIT_CMD:-}" ] || exec "$RECOVERY_KIT_CMD" "$@"
	case "$1" in
	help) echo "  recovery-kit backup-key" >&2 ;;
	backup-key)
		IFS= read -r pass
		printf '# recipient: age1pretend\n-----BEGIN AGE ENCRYPTED FILE-----\n%s\n-----END AGE ENCRYPTED FILE-----\n' "$(printf '%s' "$pass" | sha256sum | cut -c1-64)" ;;
	seal) base64; echo END-SEALED ;;
	unseal)
		IFS= read -r pass
		sum=""
		while IFS= read -r l; do case "$l" in "#"* | *BEGIN*) ;; *END\ AGE*) break ;; *) sum="$l" ;; esac; done
		[ "$sum" = "$(printf '%s' "$pass" | sha256sum | cut -c1-64)" ] || { echo "recovery-kit: the passphrase does not open this backup" >&2; exit 2; }
		body="$(cat)"
		[ "${body##*$'\n'}" = END-SEALED ] || { echo "recovery-kit: damaged" >&2; exit 1; }
		printf '%s\n' "${body%END-SEALED}" | base64 -d ;;
	esac
}
case "$*" in
run\ *--entrypoint\ /app/recovery-kit*)
	[ -z "${FAIL_SEAL:-}" ] || case "$*" in *" seal "*) cat >/dev/null; echo "seal failed" >&2; exit 1 ;; esac
	while [ "$1" != server:v9 ]; do shift; done
	shift
	kit "$@"
	exit ;;
esac
case "$1" in
compose)
	[ -n "${COMPOSE_LOG:-}" ] && echo "$*" >>"$COMPOSE_LOG"
	case "$*" in *"config --images recovery-kit") echo server:v9; exit ;; esac
	case "$2" in
	ps) [ -n "${WITH_SIGNER:-}" ] && printf 'api\nsigner\n' || printf 'api\n' ;;
	config) if [ "${3:-}" = "--images" ]; then echo postgres:17; else echo '  "name": "stubproj",'; fi ;;
	exec) case "$*" in *"FROM pg_database"*) echo 1 ;; *to_regclass*) echo "${TENANTS_IN_STAGE:-yes}" ;; *psql*) echo "tenants 1" ;; *pg_restore*) cat >/dev/null ;; *) echo "PLAINTEXT-DUMP" ;; esac ;;
	esac ;;
exec) case "$*" in *pg_dump*) echo "EXTERNAL-DUMP" ;; *"FROM pg_database"*) echo 1 ;; *to_regclass*) echo "${TENANTS_IN_STAGE:-yes}" ;; *pg_restore*) cat >/dev/null ;; *psql*) echo "tenants 1" ;; esac ;;
rm) ;;
volume) [ "$3" = "stubproj_signer-state" ] && [ -n "${WITH_SIGNER:-}" ] || { [ "$3" = "stubproj_signer-keys" ] && [ -n "${WITH_SIGNER:-}" ]; } ;;
run)
	case "$*" in
	*-d\ --name*) ;;
	*pg_restore*)
		# --list stops after the table of contents: read one byte only.
		head -c 1 >/dev/null
		[ -n "${NO_TABLES:-}" ] || echo "4321; 0 16385 TABLE DATA public tenants openctem"
		[ -z "${FAIL_DUMPCHECK:-}" ] ;;
	*xzf*) cat >/dev/null ;;
	*tar*)
		[ -z "${FAIL_VOLUME:-}" ] || { echo boom >&2; exit 1; }
		[ -z "${KILL_RUN:-}" ] || { kill -TERM "$(cat "$KILL_RUN")"; sleep 1; }
		echo "PLAINTEXT-TAR" | gzip ;;
	esac ;;
esac
STUB
	cat >"$d/bin/age" <<'STUB'
#!/usr/bin/env bash
case "$1" in
-d) shift; [ "$1" = -i ] && shift 2; base64 -d <"$1" ;;
*) base64 ;;
esac
STUB
	chmod +x "$d/bin/docker" "$d/bin/age"
	echo "$d"
}
run_backup() { # run_backup <fixture> [env assignments...]; prints rc
	local d="$1"
	shift
	(cd "$d/deploy" && env PATH="$d/bin:$PATH" BACKUP_DIR="$d/backups" BACKUP_STATUS_DIR="$d/status" "$@" bash ./backup.sh backup >"$d/out" 2>&1) && echo 0 || echo $?
}

# 1. with a recipient: every file is .age, no plaintext remains, env is its own archive.
d="$(fixture)"
rc="$(run_backup "$d" WITH_SIGNER=1 BACKUP_AGE_RECIPIENT=age1testrecipient)"
b="$(find "$d/backups" -mindepth 1 -maxdepth 1 -type d | head -1)"
[ "$rc" = 0 ] || bad "recipient run failed ($rc): $(tail -3 "$d/out")"
plain="$(find "$b" -type f ! -name '*.age' ! -name VERSION | wc -l)"
[ "$plain" = 0 ] && ok "recipient: no plaintext file remains" || bad "recipient: $plain plaintext files"
for f in openctem.dump api-data.tar.gz gateway-data.tar.gz signer-keys.tar.gz signer-state.tar.gz env.tar.gz; do
	[ -s "$b/$f.age" ] || bad "recipient: $f.age missing"
done
! grep -rq 'secretsecret\|PLAINTEXT' "$b" && ok "recipient: no secret in the backup directory" || bad "recipient: plaintext content found"
! grep -q 'WARNING' "$d/out" && ok "recipient: no plaintext warning" || bad "recipient: unexpected warning"

# 2. without a recipient: plaintext files, said in one plain line.
d="$(fixture)"
rc="$(run_backup "$d")"
b="$(find "$d/backups" -mindepth 1 -maxdepth 1 -type d | head -1)"
[ "$rc" = 0 ] || bad "plain run failed ($rc)"
! grep -q 'WARNING' "$d/out" && [ "$(grep -c 'not encrypted' "$d/out")" = 1 ] && ok "no recipient: one plain line, no warning" || bad "no recipient: $(grep -i 'warn\|encrypt' "$d/out")"
[ -s "$b/openctem.dump" ] && [ -s "$b/env.tar.gz" ] && [ ! -e "$b/signer-keys.tar.gz" ] && ok "no recipient: plaintext files, signer volumes skipped when absent" || bad "no recipient: unexpected layout"

# 3. a failure inside volume_tar writes exit code 1 to the status file.
d="$(fixture)"
rc="$(run_backup "$d" FAIL_VOLUME=1)"
[ "$rc" != 0 ] || bad "failing volume: script exited 0"
grep -q '^openctem_backup_last_exit_code 1$' "$d/status/openctem_backup.prom" 2>/dev/null && ok "volume_tar failure records exit code 1" || bad "volume_tar failure not recorded"

# 3b. only the status cannot be written (as with a root-owned backup-status): the backup
#     is good, says so with the one command that fixes it, and exits 0.
d="$(fixture)"
mkdir -p "$d/status/openctem_backup.prom.tmp" # the status file cannot be written
rc="$(run_backup "$d")"
[ "$rc" = 0 ] && grep -q 'the backup is good, only its status could not be written' "$d/out" && ! grep -q 'FAILED' "$d/out" && grep -q ' OK ' "$d/out" &&
	ok "unwritable status: the backup succeeds and says what is wrong" || bad "unwritable status: rc=$rc $(tail -4 "$d/out")"
grep -qF "sudo chown -R $(id -u):$(id -g) '$d/status'" "$d/out" && ok "unwritable status: names the fix" || bad "unwritable status: no fix command"
rc="$(run_backup "$d" FAIL_VOLUME=1)"
[ "$rc" != 0 ] && grep -q 'FAILED' "$d/out" && ! grep -q 'the backup is good' "$d/out" && ok "unwritable status and a failed step: still FAILED" || bad "failed step with unwritable status: rc=$rc"

# 4. a failure with a recipient leaves no plaintext behind.
d="$(fixture)"
rc="$(run_backup "$d" FAIL_VOLUME=1 BACKUP_AGE_RECIPIENT=age1testrecipient)"
plain="$(find "$d/backups" -type f ! -name '*.age' ! -name VERSION | wc -l)"
[ "$plain" = 0 ] && ok "failed encrypted run leaves no plaintext" || bad "failed encrypted run left $plain plaintext files"

# 5. verify decrypts with BACKUP_AGE_IDENTITY and refuses without it.
d="$(fixture)"
run_backup "$d" BACKUP_AGE_RECIPIENT=age1testrecipient >/dev/null
: >"$d/id.txt"
rc=0; (cd "$d/deploy" && env PATH="$d/bin:$PATH" BACKUP_DIR="$d/backups" bash ./backup.sh verify >"$d/vout" 2>&1) || rc=$?
[ "$rc" != 0 ] && grep -q 'BACKUP_AGE_IDENTITY' "$d/vout" && ok "verify refuses an encrypted backup without an identity" || bad "verify without identity: rc=$rc"
rc=0; (cd "$d/deploy" && env PATH="$d/bin:$PATH" BACKUP_DIR="$d/backups" BACKUP_AGE_IDENTITY="$d/id.txt" bash ./backup.sh verify >"$d/vout" 2>&1) || true
grep -q 'volume archives OK' "$d/vout" && ok "verify decrypts with the identity" || bad "verify with identity: $(tail -3 "$d/vout")"

# 6. an unreadable dump fails the run (checked on the way through, no plaintext file needed).
d="$(fixture)"
rc="$(run_backup "$d" FAIL_DUMPCHECK=1 BACKUP_AGE_RECIPIENT=age1testrecipient)"
[ "$rc" != 0 ] && grep -q 'not a readable pg_dump archive' "$d/out" && ok "unreadable dump fails the run" || bad "unreadable dump: rc=$rc"

# 7. restore stops the job signer before its volumes are replaced, and only
#    when it runs.
for with in 1 ""; do
	d="$(fixture)"
	run_backup "$d" WITH_SIGNER=1 >/dev/null
	b="$(find "$d/backups" -mindepth 1 -maxdepth 1 -type d | head -1)"
	rc=0; (cd "$d/deploy" && env PATH="$d/bin:$PATH" BACKUP_DIR="$d/backups" WITH_SIGNER="$with" COMPOSE_LOG="$d/compose.log" \
		bash ./backup.sh restore "$b" --yes >"$d/rout" 2>&1) || rc=$?
	stop="$(grep '^compose stop' "$d/compose.log" || true)"
	if [ -n "$with" ]; then
		[ "$rc" = 0 ] && [ "$stop" = "compose stop gateway web console api signer" ] && ok "restore stops a running signer" || bad "restore with signer: rc=$rc stop=[$stop] $(tail -3 "$d/rout")"
	else
		[ "$rc" = 0 ] && [ "$stop" = "compose stop gateway web console api" ] && ok "restore without a running signer stops the rest" || bad "restore without signer: rc=$rc stop=[$stop] $(tail -3 "$d/rout")"
	fi
done

# 8. Encryption with the recovery passphrase (docs/specs/backup-encryption-option.md).
be() { # be <fixture> [env...] -- <args...>: ./openctem backup-encryption; prints rc
	local d="$1" e=()
	shift
	while [ "$1" != -- ]; do e+=("$1"); shift; done
	shift
	(cd "$d/deploy" && env PATH="$d/bin:$PATH" DOCKER_LOG="$d/dlog" ${e[@]+"${e[@]}"} bash ./openctem backup-encryption "$@" </dev/null >"$d/beout" 2>&1) && echo 0 || echo $?
}
bk() { # bk <fixture> <args...>: ./backup.sh without a terminal; prints rc
	local d="$1"
	shift
	(cd "$d/deploy" && env PATH="$d/bin:$PATH" DOCKER_LOG="$d/dlog" COMPOSE_LOG="$d/compose.log" BACKUP_DIR="$d/backups" BACKUP_STATUS_DIR="$d/status" bash ./backup.sh "$@" </dev/null >"$d/bkout" 2>&1) && echo 0 || echo $?
}
yes_if() { # yes_if <text> <command...>
	local t="$1"
	shift
	if "$@"; then ok "$t"; else bad "$t"; fi
}
newest_of() { find "$1/backups" -mindepth 1 -maxdepth 1 -type d | sort | tail -1; }
plain_in() { find "$1" -type f ! -name '*.age' ! -name VERSION ! -name KEY | wc -l; }
tick() { mv "$(newest_of "$1")" "$1/backups/$2"; } # two runs in one second share a name

d="$(fixture)"
key="$d/deploy/backup-secrets/backup_encryption"
printf 'a passphrase of enough length\n' >"$d/p1"
printf 'another passphrase, also long\n' >"$d/p2"
chmod 600 "$d/p1" "$d/p2"
yes_if "off at first, status says so" [ "$(be "$d" -- status)$(grep -c 'not encrypted' "$d/beout")" = 01 ]
rc="$(run_backup "$d")"; tick "$d" 20260101T000000Z
yes_if "no terminal and no passphrase file: refused, names the option" bash -c "[ '$(be "$d" -- on)' != 0 ] && grep -q -- --passphrase-file '$d/beout' && [ ! -e '$key' ]"
printf 'short\n' >"$d/p0"; chmod 600 "$d/p0"
yes_if "a short passphrase is refused" bash -c "[ '$(be "$d" -- on --passphrase-file "$d/p0")' != 0 ] && [ ! -e '$key' ]"
yes_if "a release without the command: says to upgrade, changes nothing" bash -c "[ '$(be "$d" KIT_OLD=1 -- on --passphrase-file "$d/p1")' != 0 ] && grep -q 'upgrade' '$d/beout' && [ ! -e '$key' ]"
yes_if "the proof fails: nothing changes" bash -c "[ '$(be "$d" FAIL_SEAL=1 -- on --passphrase-file "$d/p1")' != 0 ] && [ -z \"\$(find '$d/deploy/backup-secrets' -name '*backup_encryption*' 2>/dev/null)\" ]"
yes_if "on" bash -c "[ '$(be "$d" -- on --passphrase-file "$d/p1")' = 0 ] && [ \$(stat -c %a '$key') = 600 ] && [ \$(stat -c %a '$d/deploy/backup-secrets') = 700 ]"
yes_if "on says what losing the passphrase means" bash -c "grep -q 'cannot be restored' '$d/beout' && grep -q 'new backups' '$d/beout'"
yes_if "status after on" bash -c "[ '$(be "$d" -- status)' = 0 ] && ! grep -q 'not encrypted' '$d/beout' && grep -q encrypted '$d/beout'"
rc="$(bk "$d" backup)"; tick "$d" 20260102T000000Z
enc="$d/backups/20260102T000000Z"
yes_if "encrypted: exit 0, only VERSION and KEY are readable" [ "$rc$(plain_in "$enc")" = 00 ]
yes_if "encrypted: carries its key, 0600" bash -c "cmp -s '$enc/KEY' '$key' && [ \$(stat -c %a '$enc/KEY') = 600 ]"
yes_if "encrypted: the run says so once, without a warning" bash -c "[ \$(grep -ci 'encrypted' '$d/bkout') = 1 ] && ! grep -q 'WARNING\|not encrypted' '$d/bkout'"
yes_if "encrypted: no secret in the directory" bash -c "! grep -rq 'secretsecret\|PLAINTEXT' '$enc'"
yes_if "restore without a terminal or passphrase file is refused by name" bash -c "[ '$(bk "$d" restore "$enc" --yes)' != 0 ] && grep -q -- --passphrase-file '$d/bkout' && ! grep -q 'compose stop' '$d/compose.log'"
yes_if "restore with a wrong passphrase stops nothing" bash -c "[ '$(bk "$d" restore "$enc" --yes --passphrase-file "$d/p2")' != 0 ] && ! grep -q 'compose stop' '$d/compose.log'"
yes_if "restore with the passphrase" bash -c "[ '$(bk "$d" restore "$enc" --yes --passphrase-file "$d/p1")' = 0 ] && grep -q 'compose stop' '$d/compose.log'"
yes_if "verify with the passphrase" bash -c "[ '$(bk "$d" verify "$enc" --passphrase-file "$d/p1")' = 0 ] && grep -q 'volume archives OK' '$d/bkout'"
yes_if "an unencrypted backup from before restores without a passphrase" [ "$(bk "$d" restore "$d/backups/20260101T000000Z" --yes)" = 0 ]
cp -R "$enc" "$d/cut"
f="$d/cut/api-data.tar.gz.age"
head -c "$(($(stat -c %s "$f") - 12))" "$f" >"$f.x" && mv "$f.x" "$f"
: >"$d/compose.log"
yes_if "a shortened file is refused before anything stops" bash -c "[ '$(bk "$d" restore "$d/cut" --yes --passphrase-file "$d/p1")' != 0 ] && ! grep -q 'compose stop' '$d/compose.log'"
yes_if "on again with another passphrase" [ "$(be "$d" -- on --passphrase-file "$d/p2")" = 0 ]
rc="$(bk "$d" backup)"; tick "$d" 20260103T000000Z
yes_if "each backup opens with its own passphrase" bash -c "[ '$rc$(bk "$d" verify "$enc" --passphrase-file "$d/p1")$(bk "$d" verify "$d/backups/20260103T000000Z" --passphrase-file "$d/p2")' = 000 ] && [ '$(bk "$d" verify "$d/backups/20260103T000000Z" --passphrase-file "$d/p1")' != 0 ]"
rc="$(run_backup "$d" FAIL_SEAL=1)"
b="$(newest_of "$d")"
yes_if "encryption fails: the run fails and leaves nothing readable" bash -c "[ '$rc' != 0 ] && [ '$(plain_in "$b")' = 0 ] && grep -q '^openctem_backup_last_exit_code 1\$' '$d/status/openctem_backup.prom'"
tick "$d" 20260104T000000Z
cp "$key" "$d/key.good"
rc="$(run_backup "$d")"; tick "$d" 20260104T010000Z
exit_code_is() { grep -q "^openctem_backup_last_exit_code $1\$" "$d/status/openctem_backup.prom"; }
yes_if "a good run says exit code 0" exit_code_is 0
printf '# recipient:\n' >"$key"
rc="$(run_backup "$d")"
yes_if "a broken key file: the run fails, never unencrypted" bash -c "[ '$rc' != 0 ] && [ \"\$(find '$d/backups' -newer '$key' -name 'openctem.dump' | wc -l)\" = 0 ] && grep -q '^openctem_backup_last_exit_code 1\$' '$d/status/openctem_backup.prom'"
cp "$d/key.good" "$key"
rc="$(run_backup "$d" BACKUP_AGE_RECIPIENT=age1testrecipient)"
b="$(newest_of "$d")"
yes_if "BACKUP_AGE_RECIPIENT wins and writes no KEY" bash -c "[ '$rc' = 0 ] && [ ! -e '$b/KEY' ] && [ -s '$b/openctem.dump.age' ]"
tick "$d" 20260105T000000Z
mv "$d/bin/age" "$d/age.away"
rc="$(run_backup "$d" BACKUP_AGE_RECIPIENT=age1testrecipient)"
yes_if "BACKUP_AGE_RECIPIENT without the age command: the run fails and records it" bash -c "[ '$rc' != 0 ] && grep -q '^openctem_backup_last_exit_code 1\$' '$d/status/openctem_backup.prom'"
mv "$d/age.away" "$d/bin/age"
yes_if "off asks nothing" bash -c "[ '$(be "$d" -- off)' = 0 ] && [ ! -e '$key' ]"
rc="$(bk "$d" backup)"
b="$(newest_of "$d")"
yes_if "after off: unencrypted, and the encrypted one still opens" bash -c "[ '$rc' = 0 ] && [ -s '$b/openctem.dump' ] && [ ! -e '$b/KEY' ] && [ '$(bk "$d" verify "$enc" --passphrase-file "$d/p1")' = 0 ]"
yes_if "no passphrase on a command line or in an output" bash -c "! grep -qF -e 'passphrase of enough' -e 'also long' '$d/dlog' '$d/compose.log' '$d/bkout' '$d/beout'"
yes_if "the key helper has no network, mount or container log" bash -c "grep 'entrypoint /app/recovery-kit' '$d/dlog' | grep -v -e '--network none.*--log-driver none' | wc -l | grep -x 0 >/dev/null && ! grep 'entrypoint /app/recovery-kit' '$d/dlog' | grep -e ' -v ' -e --volume -e --mount >/dev/null"
d="$(fixture)"
(umask 000 && run_backup "$d" >/dev/null)
yes_if "an unencrypted backup is 0700 and 0600 under a loose umask" bash -c "[ \$(stat -c %a '$d/backups') = 700 ] && [ -z \"\$(find '$d/backups' -type f ! -perm 600)\" ] && [ -z \"\$(find '$d/backups' -mindepth 1 -type d ! -perm 700)\" ]"

# 9. Every way a run can end early is recorded, after a run that was good.
# shellcheck disable=SC2016 # expanded by the scripts these lines start
failed_run() { # failed_run <text> <what the output says> <env assignments...>: a good run, then one that fails
	local t="$1" says="$2" rc d last
	shift 2
	d="$(fixture)"
	printf '#!/bin/sh\n[ -z "$FAIL_RMDIR" ] || { echo "rmdir failed" >&2; exit 1; }\nexec /usr/bin/env -i PATH=/usr/bin:/bin rmdir "$@"\n' >"$d/bin/rmdir"
	chmod +x "$d/bin/rmdir"
	: >"$d/file"
	rc="$(run_backup "$d")"
	last="$(grep '^openctem_backup_last_success' "$d/status/openctem_backup.prom")"
	[ "$rc" = 0 ] && grep -q '^openctem_backup_last_exit_code 0$' "$d/status/openctem_backup.prom" || bad "$t: the good run before it"
	tick "$d" 20260101T000000Z
	(cd "$d/deploy" && env PATH="$d/bin:$PATH" BACKUP_DIR="$d/backups" BACKUP_STATUS_DIR="$d/status" "${@//@/$d}" \
		bash -c 'echo $$ >"$1/pid"; exec bash ./backup.sh backup' _ "$d" >"$d/out" 2>&1) && rc=0 || rc=$?
	[ "$rc" != 0 ] && grep -q "$says" "$d/out" && grep -q '^openctem_backup_last_exit_code 1$' "$d/status/openctem_backup.prom" &&
		[ "$(grep '^openctem_backup_last_success' "$d/status/openctem_backup.prom")" = "$last" ] && ok "$t" || bad "$t: rc=$rc $(tail -2 "$d/out")"
}
failed_run "recorded: the dump is not readable" 'not a readable pg_dump archive' FAIL_DUMPCHECK=1
failed_run "recorded: the backup directory cannot be made" 'FAILED' BACKUP_DIR=@/file/backups
failed_run "recorded: an old backup cannot be removed" 'rmdir failed' KEEP=1 FAIL_RMDIR=1
failed_run "recorded: the run is stopped from outside" 'FAILED' KILL_RUN=@/pid
failed_run "recorded: a step fails" 'boom' FAIL_VOLUME=1

# The bundled database's statements are left out of its slow-statement log.
d="$(fixture)"
rc="$(run_backup "$d" DOCKER_LOG="$d/dlog")"
calls="$(grep -E '^compose exec .* (pg_dump|pg_restore|psql) ' "$d/dlog" || true)"
[ "$rc" = 0 ] && [ -n "$calls" ] && ! grep -qv -- '-e PGOPTIONS=-c log_min_duration_statement=-1 postgres ' <<<"$calls" &&
	ok "bundled database: the dump is left out of the slow-statement log" || bad "quiet dump: rc=$rc $calls"

# 10. A database outside the compose file (DB_HOST): dumped, restored and
#     verified there, with the connection the compose jobs use, never through
#     the bundled postgres service.
d="$(fixture)"
printf 'DB_HOST=db.example.test\n' >>"$d/deploy/.env"
rc="$(run_backup "$d" DOCKER_LOG="$d/dlog")"
b="$(find "$d/backups" -mindepth 1 -maxdepth 1 -type d | head -1)"
[ "$rc" = 0 ] && grep -q '^compose run -d --rm --no-deps .*--entrypoint sleep db-roles' "$d/dlog" && grep -q '^exec -i stubproj-db-tools-[0-9]* pg_dump ' "$d/dlog" && grep -q '^rm -f stubproj-db-tools-' "$d/dlog" && [ "$(cat "$b/openctem.dump")" = EXTERNAL-DUMP ] &&
	! grep -q 'compose exec' "$d/dlog" && ! grep -q 'PGOPTIONS' "$d/dlog" && ok "external database: the dump is taken from it" || bad "external dump: rc=$rc $(grep -E 'pg_dump' "$d/dlog" | head -2)"
: >"$d/dlog"
rc=0; (cd "$d/deploy" && env PATH="$d/bin:$PATH" BACKUP_DIR="$d/backups" DOCKER_LOG="$d/dlog" bash ./backup.sh restore "$b" --yes >"$d/rout" 2>&1) || rc=$?
[ "$rc" = 0 ] && grep -q '^exec -i stubproj-db-tools-[0-9]* pg_restore ' "$d/dlog" && ! grep -q 'compose exec' "$d/dlog" && ok "external database: restored into it" || bad "external restore: rc=$rc $(tail -3 "$d/rout")"
grep -q "docker compose run --rm --no-deps --entrypoint psql db-roles .*DROP DATABASE" "$d/rout" && ok "external database: the drop hint names it" || bad "drop hint: $(tail -2 "$d/rout")"
: >"$d/dlog"
rc=0; (cd "$d/deploy" && env PATH="$d/bin:$PATH" BACKUP_DIR="$d/backups" DOCKER_LOG="$d/dlog" bash ./backup.sh verify "$b" >"$d/vout" 2>&1) || rc=$?
[ "$rc" = 0 ] && grep -q '^exec -i stubproj-db-tools-[0-9]* psql ' "$d/dlog" && ! grep -q 'compose exec' "$d/dlog" && ok "external database: verify compares with it" || bad "external verify: rc=$rc $(tail -3 "$d/vout")"

# 11. a dump without our tables is never a backup.
d="$(fixture)"
rc="$(run_backup "$d" NO_TABLES=1)"
[ "$rc" != 0 ] && grep -q 'holds no OpenCTEM data' "$d/out" && ! grep -q 'backup: OK' "$d/out" &&
	grep -q '^openctem_backup_last_exit_code 1$' "$d/status/openctem_backup.prom" && ok "a dump with none of our tables fails the run" || bad "empty dump: rc=$rc $(tail -2 "$d/out")"

# 12. and one already on disk is not restored over the database.
d="$(fixture)"
run_backup "$d" >/dev/null
b="$(find "$d/backups" -mindepth 1 -maxdepth 1 -type d | head -1)"
rc=0; (cd "$d/deploy" && env PATH="$d/bin:$PATH" BACKUP_DIR="$d/backups" TENANTS_IN_STAGE=no DOCKER_LOG="$d/dlog" bash ./backup.sh restore "$b" --yes >"$d/rout" 2>&1) || rc=$?
[ "$rc" != 0 ] && grep -q 'holds no OpenCTEM data' "$d/rout" && ! grep -q 'RENAME' "$d/dlog" && ok "restore refuses a dump without our tables" || bad "empty restore: rc=$rc $(tail -3 "$d/rout")"

echo "passed: $pass failed: $failed"
[ "$failed" = 0 ]
