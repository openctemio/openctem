# shellcheck shell=bash
# Encrypted backups, an option of the Compose deployment
# (docs/specs/backup-encryption-option.md). Sourced by backup.sh, install.sh
# and ./openctem. Callers define dc() and die(), and set be_dir to the
# directory of the backup secrets.
#
# On means that be_dir/backup_encryption exists: a public key, and its secret
# key sealed to the recovery passphrase. Every encrypted backup holds a copy
# (KEY), so the backup and the passphrase are all a restore needs.
#
# The passphrase is kept in be_pass and goes to the container on stdin only.
# shellcheck disable=SC2154 # be_dir is set by the caller

# shellcheck disable=SC2034 # read by ./openctem
BE_MIN_PASS=12
be_pass=""
be_image=""

be_file() { printf '%s' "$be_dir/backup_encryption"; }
be_is_on() { [ -e "$(be_file)" ]; }

# be_recipient <key file>: its public key, empty when there is none.
be_recipient() { sed -n 's/^# recipient: \(age1[0-9a-z]\{1,\}\)$/\1/p' "$1" 2>/dev/null | sed -n 1p; }

# be_run <args...>: the recovery-kit command of this release's API image, with
# no network, no mount, no capability and no container log.
be_run() {
	docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
		--log-driver none --entrypoint /app/recovery-kit "$be_image" "$@"
}

# be_find_image: sets be_image to the image the recovery-kit service uses.
be_find_image() {
	[ -z "$be_image" ] || return 0
	be_image="$(COMPOSE_PROFILES=tools dc config --images recovery-kit 2>/dev/null | sed -n 1p)" || true
	[ -n "$be_image" ] || die "could not read the API image from the compose files (docker compose config)"
}

# be_available: this release's image can encrypt backups.
be_available() {
	be_find_image
	case "$(be_run help </dev/null 2>&1 || true)" in *"recovery-kit backup-key"*) return 0 ;; esac
	return 1
}

# be_unseal <key file> <sealed file or ->: plaintext on stdout.
be_unseal() {
	{ printf '%s\n' "$be_pass"; cat "$1" "$2"; } | be_run unseal
}

# be_enable: a new key for the passphrase in be_pass. It takes effect only
# after a sample was sealed and opened again.
be_enable() {
	local tmp sample got=""
	be_find_image
	[ -d "$be_dir" ] || install -d -m 0700 "$be_dir"
	tmp="$be_dir/.backup_encryption.$$"
	sample="openctem backup $(date -u +%s)"
	if (umask 077 && printf '%s\n' "$be_pass" | be_run backup-key >"$tmp") && [ -n "$(be_recipient "$tmp")" ]; then
		got="$(printf '%s' "$sample" | be_run seal -recipient "$(be_recipient "$tmp")" | be_unseal "$tmp" -)" || got=""
	fi
	if [ "$got" != "$sample" ]; then
		rm -f "$tmp"
		return 1
	fi
	mv "$tmp" "$(be_file)"
}

# be_passphrase_from_file <file>: its first line.
be_passphrase_from_file() {
	if [ ! -f "$1" ] || [ ! -r "$1" ]; then
		die "the passphrase file $1 is not a readable file"
	fi
	IFS= read -r be_pass <"$1" || [ -n "$be_pass" ] || die "the passphrase file $1 is empty"
	be_pass="${be_pass%$'\r'}"
}

# be_ask_passphrase <question>: at the terminal, nothing echoed.
be_ask_passphrase() {
	IFS= read -r -s -p "$1: " be_pass || die "no answer (end of input)"
	printf '\n' >&2
}
