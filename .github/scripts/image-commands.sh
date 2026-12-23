#!/usr/bin/env bash
# image-commands.sh <openctem-server image>: the operator commands work in the
# built image. image-guard.sh runs it before the image is pushed and on every
# image build of the merge queue.
#
#   1. every command of server/internal/server/tools.go is in /app (each is a
#      link to the server binary; a missing link makes the command unavailable
#      although the binary has it);
#   2. the recovery kit: write one from synthetic keys, delete the keys, open
#      the kit with the passphrase and compare; a wrong passphrase opens
#      nothing. The full restore of an installation is part of the first-day
#      path (server/deploy/e2e/recovery.sh).
# The keys are made here for this run; the containers have no network.
set -euo pipefail
img="$1"
root="$(cd "$(dirname "$0")/../.." && pwd)"
fail=0
bad() { echo "::error::image-commands: $*"; fail=1; }

want="$(sed -nE 's/^\t"([a-z-]+)":[[:space:]]+[a-z]+\.Main,$/\1/p' "$root/server/internal/server/tools.go" | sort)"
[[ -n "$want" ]] || { echo "::error::image-commands: read no command from tools.go"; exit 1; }
c="$(docker create "$img")"
have="$(docker export "$c" | tar -tf - | sed -nE 's#^app/([a-z-]+)$#\1#p' | sort)"
docker rm "$c" >/dev/null
missing="$(comm -23 <(printf '%s\n' "$want") <(printf '%s\n' "$have"))"
if [[ -n "$missing" ]]; then
  bad "not in the image: $(tr '\n' ' ' <<<"$missing")(add them to the list in server/Dockerfile)"
  exit 1
fi
echo "image-commands: $(wc -l <<<"$want") operator commands are in the image"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
src="$work/src" out="$work/out" pki="gateway-data/caddy/pki/authorities/local"
mkdir -p "$src/env" "$src/signer-keys" "$src/$pki" "$src/api-data/sensor-ca" "$src/backup-secrets" "$out"
{
  echo "APP_ENCRYPTION_KEY=$(openssl rand -hex 32)"
  echo "FINGERPRINT_KEY=$(openssl rand -hex 32)"
  echo "OPENCTEM_HOSTNAME=kit.example.com"
} >"$src/env/.env"
for f in signer-keys/signer.key "$pki/root.crt" "$pki/root.key" api-data/sensor-ca/sensor-ca.pem backup-secrets/cipher_pass; do
  openssl rand -base64 48 >"$src/$f"
done
cp -R "$src" "$work/expected"
pass="$(openssl rand -base64 24)"
kit() { docker run --rm -i --network none --read-only --cap-drop ALL --cap-add DAC_READ_SEARCH --user 0:0 -v "$src:/kit:ro" --entrypoint /app/recovery-kit "$img" "$@"; }

if ! printf '%s\n' "$pass" | kit create -host kit.example.com -version v0.0.0 >"$work/kit.age"; then
  bad "recovery-kit create failed"
  exit 1
fi
if grep -qaF -- "$(sed -n 's/^APP_ENCRYPTION_KEY=//p' "$src/env/.env")" "$work/kit.age"; then bad "the kit holds the encryption key in clear"; fi
find "$src" -mindepth 1 -delete # the keys are lost
if ! { printf '%s\n' "$pass"; cat "$work/kit.age"; } | kit extract | tar -x -C "$out"; then
  bad "recovery-kit extract failed"
  exit 1
fi
same() { cmp -s "$work/expected/$1" "$out/$2" || bad "the kit gives back another $2"; }
same env/.env env/.env
same signer-keys/signer.key signer-keys/signer.key
same "$pki/root.crt" gateway-ca/root.crt
same "$pki/root.key" gateway-ca/root.key
same api-data/sensor-ca/sensor-ca.pem sensor-ca/sensor-ca.pem
same backup-secrets/cipher_pass backup-secrets/cipher_pass
if { printf 'not the passphrase\n'; cat "$work/kit.age"; } | kit extract >"$work/wrong.tar" 2>/dev/null; then bad "a wrong passphrase opened the kit"; fi
[[ ! -s "$work/wrong.tar" ]] || bad "a wrong passphrase gave output"

[[ "$fail" = 0 ]] && echo "image-commands: the recovery kit opens again and gives every key back"
exit "$fail"
