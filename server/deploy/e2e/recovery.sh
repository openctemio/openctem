#!/usr/bin/env bash
# recovery.sh: lose the keys of an installation and restore them from its
# recovery kit (docs/deployment/recovery-kit.md, "Restore on a new host",
# without a backup.sh archive). Runs on host A of the first-day test, inside
# that throwaway container, in the release bundle's directory; run.sh copies
# it in and firstday.py calls it. Never run it on a real installation.
#
#   recovery.sh <kit> <passphrase file>
#
# Kept: the database volume (what a database backup holds). Deleted: .env,
# backup-secrets/ and every other volume, with the encryption key, the job
# signer's key and both CAs in them. firstday.py then signs in with the same
# authenticator (its secret is stored encrypted) and waits for the paired
# sensor, which trusts the restored signer and CA.
set -euo pipefail
kit="$1" pass="$2" out=/root/kit-restore
[[ "$(hostname)" == a-host && -f /usr/local/bin/host-prep.sh ]] || { echo "recovery: runs only on host A of the first-day test" >&2; exit 1; }
[[ -f docker-compose.yml && -f .env ]] || { echo "recovery: not a deployment directory" >&2; exit 1; }
say() { echo "recovery: $*"; }

say "the drill on the running installation"
./openctem recovery-kit verify "$kit" --passphrase-file "$pass"

project="$(docker compose config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')"
volumes() { docker volume ls -q --filter "label=com.docker.compose.project=$project" "$@"; }
db="$(volumes --filter label=com.docker.compose.volume=postgres-data)"
[[ -n "$db" ]] || { echo "recovery: no database volume" >&2; exit 1; }

say "delete every key (kept: the database, $db)"
docker compose down --timeout 60 >/dev/null 2>&1
for v in $(volumes); do
	[[ "$v" == "$db" ]] || docker volume rm "$v" >/dev/null
done
rm -rf .env .env.* backup-secrets ca
[[ "$(volumes)" == "$db" ]] || { echo "recovery: key volumes are still there" >&2; exit 1; }

say "open the kit and put the keys back"
./openctem recovery-kit extract "$kit" "$out" --passphrase-file "$pass"
install -m 0600 "$out/env/.env" .env
install -d -m 0700 backup-secrets
install -m 0600 "$out/backup-secrets/cipher_pass" backup-secrets/cipher_pass
# As the guide shows it: create the containers (and their volumes) without
# starting them, then copy each part in with the owner of its volume.
docker compose create >/dev/null 2>&1
put() { # put <volume> <from, in the kit> <to, in the volume>
	docker run --rm --network none --user 0:0 -v "${project}_$1:/to" -v "$out/$2:/from:ro" postgres:17 \
		sh -c 'mkdir -p "/to/$1" && cp /from/* "/to/$1/" && chown -R "$(stat -c %u:%g /to)" /to' sh "$3"
}
put signer-keys signer-keys .
[[ ! -d "$out/gateway-ca" ]] || put gateway-data gateway-ca caddy/pki/authorities/local
[[ ! -d "$out/sensor-ca" ]] || put api-data sensor-ca sensor-ca

say "start"
docker compose up -d --wait --wait-timeout 420 || { docker compose ps -a >&2; exit 1; }
say "the drill on the restored installation"
./openctem recovery-kit verify "$kit" --passphrase-file "$pass"
rm -rf "$out"
say "restored"
