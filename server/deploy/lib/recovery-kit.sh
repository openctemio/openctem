# shellcheck shell=bash
# The recovery kit of the Compose deployment (docs/deployment/recovery-kit.md):
# one file, encrypted with age to a recovery passphrase, holding what a restore
# needs besides the database dump. Written and checked by the recovery-kit
# command of the API image (the recovery-kit service in docker-compose.yml).
# Sourced by install.sh and ./openctem after lib/common.sh; callers set `here`
# and define dc().
#
# The passphrase is read with `read -s` or from a file, kept in the variable
# rk_pass and handed to the container on stdin only: never on a command line,
# in the environment, in a log or on the screen.
# shellcheck disable=SC2154 # here and oc_prog are set by the caller

RK_MIN_PASS=12
rk_pass=""
rk_code=""

# rk_default_out <host>: openctem-recovery-kit-<host>-<UTC date>.age in the
# home directory (outside the deploy directory); a time is added when a kit of
# that name exists.
rk_default_out() {
	local base
	base="${HOME:-/root}/openctem-recovery-kit-$1-$(date -u +%Y%m%d)"
	if [[ -e "$base.age" ]]; then printf '%s' "$base-$(date -u +%H%M%S).age"; else printf '%s' "$base.age"; fi
}

# rk_check_out <path>: a new file in an existing directory.
rk_check_out() {
	[[ -n "$1" ]] || die "the recovery kit needs a file name"
	[[ ! -e "$1" ]] || die "$1 already exists; the recovery kit is never written over a file: name a new one"
	[[ -d "$(dirname "$1")" ]] || die "the directory of $1 does not exist"
	case "$(cd "$(dirname "$1")" && pwd -P)/" in
	"$here"/*) warn "$1 is inside the deploy directory: copy it off this server, a kit next to what it protects is lost with it" ;;
	esac
}

# rk_pass_ok: the passphrase in rk_pass is long enough.
rk_pass_ok() { ((${#rk_pass} >= RK_MIN_PASS)); }

# rk_passphrase_from_file <file>: its first line becomes the passphrase.
rk_passphrase_from_file() {
	local f="$1" mode
	[[ -f "$f" && -r "$f" ]] || die "the passphrase file $f is not a readable file"
	mode="$(stat -c %a "$f" 2>/dev/null || echo 600)"
	[[ "${mode: -2}" == 00 ]] || warn "the passphrase file $f can be read by other users (mode $mode): chmod 600 it, and delete it once the kit is stored"
	IFS= read -r rk_pass <"$f" || [[ -n "$rk_pass" ]] || die "the passphrase file $f is empty"
	rk_pass="${rk_pass%$'\r'}"
	rk_pass_ok || die "the recovery passphrase in $f must be at least $RK_MIN_PASS characters"
}

# rk_ask_passphrase: twice at the terminal, nothing echoed.
rk_ask_passphrase() {
	local again
	say "The recovery kit is one encrypted file with what a restore needs besides the"
	say "database: the encryption key and the other secrets of .env, the job signer's key"
	say "and the certificate authorities. A database backup cannot be restored without it."
	while :; do
		IFS= read -r -s -p "Recovery passphrase (at least $RK_MIN_PASS characters; keep it apart from the kit): " rk_pass || die "no answer (end of input)"
		printf '\n'
		if ! rk_pass_ok; then
			say "  at least $RK_MIN_PASS characters (a few words is fine)"
			continue
		fi
		IFS= read -r -s -p "The same passphrase again: " again || die "no answer (end of input)"
		printf '\n'
		[[ "$again" == "$rk_pass" ]] && break
		say "  the two do not match; once more"
	done
}

# rk_normalize <code>: as typed back, compared the forgiving way (case, spaces
# and dashes ignored, O read as 0, I and L as 1).
rk_normalize() {
	local c
	c="$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]' | tr -d ' \t-')"
	c="${c//O/0}"
	c="${c//I/1}"
	printf '%s' "${c//L/1}"
}

# rk_secrets_dir: the backup secrets' directory (BACKUP_SECRETS_DIR).
rk_secrets_dir() {
	local dir
	dir="$(env_get "$here/.env" BACKUP_SECRETS_DIR)"
	dir="${dir:-./backup-secrets}"
	[[ "$dir" == /* ]] || dir="$here/${dir#./}"
	printf '%s' "$dir"
}

# rk_ensure_cipher_pass: backup-secrets/cipher_pass, the off-host backup's
# encryption key, made once (0600 in a 0700 directory). The recovery kit
# carries it, so a lost host does not take the backups with it.
rk_ensure_cipher_pass() {
	local dir
	dir="$(rk_secrets_dir)"
	[[ -d "$dir" ]] || install -d -m 0700 "$dir"
	[[ -e "$dir/cipher_pass" ]] && return 0
	(umask 077 && openssl rand -base64 32 | tr -d '\n' >"$dir/cipher_pass.tmp" && mv "$dir/cipher_pass.tmp" "$dir/cipher_pass") ||
		{ rm -f "$dir/cipher_pass.tmp"; die "could not create $dir/cipher_pass (openssl rand)"; }
	info "created $dir/cipher_pass (the off-host backup's encryption key; it goes into the recovery kit)"
}

# rk_available: the release's API image has the recovery-kit command.
rk_available() {
	local out
	out="$(dc run --rm --no-deps -T recovery-kit help </dev/null 2>&1)" && return 0
	case "$out" in *"recovery-kit create"*) return 0 ;; esac
	return 1
}

# rk_create <out> <host> <version>: writes the kit (0600) from rk_pass; the
# check code lands in rk_code. A failed run leaves no file.
rk_create() {
	local out="$1" tmp errf rc=0
	rk_ensure_cipher_pass
	tmp="$out.partial.$$"
	errf="$(mktemp)"
	(umask 077 && printf '%s\n' "$rk_pass" | dc run --rm --no-deps -T recovery-kit create -host "$2" -version "$3" >"$tmp" 2>"$errf") || rc=$?
	rk_code="$(sed -n 's/^check_code: //p' "$errf" | tail -n 1)"
	if ((rc != 0)) || [[ ! -s "$tmp" || ! "$rk_code" =~ ^[0-9A-Z]{6}$ ]]; then
		rm -f "$tmp"
		sed '/^check_code: /d' "$errf" >&2
		rm -f "$errf"
		return 1
	fi
	grep -v '^check_code: ' "$errf" | sed "s/^/$oc_prog: /" || true
	rm -f "$errf"
	chmod 600 "$tmp"
	mv "$tmp" "$out"
}

# rk_show_and_confirm <out> <interactive>: prints where the kit is and its
# check code; at a terminal the code must be typed back.
rk_show_and_confirm() {
	local typed
	say ""
	say "Recovery kit: $1 (mode 0600)"
	say "  Check code: $rk_code"
	say "  Copy it off this server now (an offline disk, a password manager) and keep"
	say "  the passphrase apart from it. Write the check code down with it: the restore"
	say "  drill (./openctem recovery-kit verify <kit>) shows the same code."
	[[ -n "$2" ]] || return 0
	while :; do
		read -r -p "Type the check code to confirm you have stored the kit and the code: " typed || die "no answer (end of input)"
		[[ "$(rk_normalize "$typed")" == "$rk_code" ]] && break
		say "  that is not the code shown above ($rk_code)"
	done
	info "recovery kit confirmed"
}

# rk_running_checks: the key check values of the running API (never the keys),
# empty when it does not run or its release has no recovery-kit command.
rk_running_checks() {
	[[ "$(dc ps --format '{{.State}}' api 2>/dev/null)" == running ]] || return 0
	dc exec -T api /app/recovery-kit key-check </dev/null 2>/dev/null | tr -d '\r' | head -n 1 || true
}

# rk_verify <kit>: the restore drill; its exit code is the command's.
rk_verify() {
	local running args=(verify)
	running="$(rk_running_checks)"
	if [[ -n "$running" ]]; then
		args+=(-running "$running")
	else
		info "the API is not running here (or is older than this command): the keys are compared with .env only"
	fi
	{ printf '%s\n' "$rk_pass"; cat "$1"; } | dc run --rm --no-deps -T recovery-kit "${args[@]}"
}

# rk_extract <kit> <new dir>: the kit's files, for a restore (plaintext: the
# directory is 0700 and should be removed once the restore is done). Works on
# a new host before any .env exists: it runs the API image of this
# directory's release directly, with no network, no mount and no capability.
# (The kit is a standard age file: `age -d kit.age | tar -x` opens it too.)
rk_extract() {
	local version image
	[[ ! -e "$2" ]] || die "$2 exists; extract into a new directory"
	version="$(env_get "$here/.env" OPENCTEM_VERSION)"
	[[ -n "$version" || ! -f "$here/VERSION" ]] || version="$(tr -d '[:space:]' <"$here/VERSION")"
	[[ -n "$version" ]] || die "the release is unknown here (no .env, no VERSION): run from the release's deploy directory"
	image="$(env_get "$here/.env" API_IMAGE)"
	image="${image:-ghcr.io/openctemio/openctem-server}:$version"
	# The kit is decrypted only by a release image whose signature verifies,
	# run by the digest the signature covers.
	local id digest
	id="$(signing_identity "$image")"
	if [[ -n "$id" ]]; then
		digest="$(cosign_verify "$image" "$id")" || die "the signature of $image does not verify; not opening the kit with it"
		image="${image%:*}@$digest"
	else
		warn "$image is not a release image: its signature is not checked"
	fi
	install -d -m 0700 "$2"
	if ! { printf '%s\n' "$rk_pass"; cat "$1"; } |
		docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
			--log-driver none --entrypoint /app/recovery-kit "$image" extract |
		tar -x -C "$2" --no-same-owner; then
		rm -rf "$2"
		die "the kit did not open (above); nothing was extracted"
	fi
	chmod -R go-rwx "$2"
	info "extracted into $2 (0700): env/.env, signer-keys/, gateway-ca/, sensor-ca/, backup-secrets/. Remove it once the restore is done"
}
