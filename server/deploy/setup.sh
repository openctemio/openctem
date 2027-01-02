#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# setup.sh: write .env for a first start of the Compose stack: the host name
# clients use and freshly generated secrets. Nothing else needs editing; every
# other setting has a default, and e-mail, sign-in providers and the like are
# set in the admin console after the first sign-in.
#
#   ./setup.sh ctem.example.com                       # TLS from the gateway's own CA
#   ./setup.sh ctem.example.com --acme you@example.com # Let's Encrypt (public DNS name)
#   ./setup.sh ctem.example.com --admin-host admin.ctem.example.com
#                                  # the platform console on its own host name
#                                  # (recommended for production)
#
# The release it installs (OPENCTEM_VERSION in .env) is the one this checkout
# is: server/deploy/VERSION (present in a release tag's checkout), else the tag
# checked out. From a branch checkout there is none: name it with
# --version vX.Y.Z (or the OPENCTEM_VERSION environment variable).
#   --version vX.Y.Z             the release to install
#
# The platform console (OPENCTEM_ADMIN_* in .env) has its own site:
#   --admin-site port|host|off   port: https://<host>:<port> (default, no DNS
#                                needed); host: its own DNS name (implied by
#                                --admin-host; the strongest isolation from
#                                the main site); off: no console site
#   --admin-host <name>          the console's DNS name (host mode)
#   --admin-port <port>          the console's port (port mode, default 8443)
#   --admin-bind <ipv4>          the host address that port is published on
#                                (port mode, default 127.0.0.1: reach it with
#                                an SSH tunnel); a private or VPN address of
#                                this host to reach it from that network
#   --admin-cidrs "<cidrs>"      client networks that may reach it, space-
#                                separated (default: private networks only)
#   --admin-public               every network (not recommended: keep it on a
#                                VPN or behind your access gateway instead)
#
# Any other .env setting, written into the new file (repeatable; checked
# first: a typed secret must be safe in a connection URL and in Compose, and
# long enough):
#   --set NAME=VALUE             e.g. --set GATEWAY_HTTPS_PORT=4443
#
# install.sh runs this script, then checks the host, verifies the image
# signatures and starts the stack: the one-command install.
#
# It never overwrites an existing .env and never prints a secret. The file is
# created mode 0600: keep it (and a backup of APP_ENCRYPTION_KEY) safe, the
# stored credentials cannot be decrypted without that key.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd -P)"
env_file="$here/.env"
example="$here/.env.example"

oc_prog=setup
# shellcheck source=lib/common.sh
. "$here/lib/common.sh"

version="${OPENCTEM_VERSION:-}" host="" acme_email="" admin_site="" admin_host="" admin_port="" admin_cidrs="" admin_public="" admin_bind=""
extra=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) [[ $# -ge 2 ]] || die "--version needs a release such as v0.15.0"; version="$2"; shift ;;
    --acme) [[ $# -ge 2 ]] || die "--acme needs an e-mail address"; acme_email="$2"; shift ;;
    --admin-site) [[ $# -ge 2 ]] || die "--admin-site needs port, host or off"; admin_site="$2"; shift ;;
    --admin-host) [[ $# -ge 2 ]] || die "--admin-host needs a host name"; admin_host="$2"; shift ;;
    --admin-port) [[ $# -ge 2 ]] || die "--admin-port needs a port number"; admin_port="$2"; shift ;;
    --admin-bind) [[ $# -ge 2 ]] || die "--admin-bind needs an IPv4 address of this host"; admin_bind="$2"; shift ;;
    --admin-cidrs) [[ $# -ge 2 ]] || die "--admin-cidrs needs a list of networks"; admin_cidrs="$2"; shift ;;
    --admin-public) admin_public=1 ;;
    --set)
      [[ $# -ge 2 && "$2" == *=* ]] || die "--set needs NAME=VALUE"
      valid_setting "${2%%=*}" "${2#*=}" || die "--set ${2%%=*}: $oc_reason"
      extra+=("$2"); shift ;;
    -h|--help) sed -n '3,/^set -euo/{/^#/p}' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) die "unknown option $1" ;;
    *) [[ -z "$host" ]] || die "one host name only"; host="$1" ;;
  esac
  shift
done

# The release to install: --version / OPENCTEM_VERSION, else the version this
# checkout is. server/deploy/VERSION exists only in a release's tree; a develop or
# branch checkout has none and must be told.
if [[ -z "$version" && -f "$here/VERSION" ]]; then
  version="$(tr -d '[:space:]' <"$here/VERSION")"
fi
if [[ -z "$version" ]] && command -v git >/dev/null 2>&1; then
  version="$(git -C "$here" describe --tags --exact-match HEAD 2>/dev/null | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true)"
fi
[[ -n "$version" ]] ||
  die "this checkout is not a release (no server/deploy/VERSION, no release tag): check out a release tag (git checkout vX.Y.Z) or pass --version vX.Y.Z"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "'$version' is not a release such as v0.15.0"

[[ -e "$env_file" ]] && die "$env_file already exists; move it away first (this script never overwrites it)"
[[ -f "$example" ]] || die "missing $example"

if [[ -z "$host" && -t 0 ]]; then
  read -r -p "DNS name or IP address browsers and sensors use: " host
fi
[[ -n "$host" ]] || die "usage: ./setup.sh <host name or IP> [--acme you@example.com]"
# A host name or an IP address only: no scheme, port, path or spaces.
[[ "$host" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || die "'$host' is not a host name or IPv4 address (no scheme, port or path)"
# The console site: host mode when a console host name is given.
[[ -n "$admin_site" ]] || { [[ -n "$admin_host" ]] && admin_site=host; } || admin_site=port
case "$admin_site" in
  port) [[ -z "$admin_host" ]] || die "--admin-host needs --admin-site host" ;;
  host)
    [[ -n "$admin_host" ]] || die "--admin-site host needs --admin-host <the console's DNS name>"
    [[ -z "$admin_port" ]] || die "--admin-port is for --admin-site port"
    [[ -z "$admin_bind" ]] || die "--admin-bind is for --admin-site port (host mode shares the main port, GATEWAY_BIND)"
    ;;
  off) [[ -z "$admin_host$admin_port$admin_cidrs$admin_public$admin_bind" ]] || die "--admin-site off takes no other console option" ;;
  *) die "--admin-site must be port, host or off" ;;
esac
if [[ -n "$admin_host" ]]; then
  [[ "$admin_host" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || die "'$admin_host' is not a host name (no scheme, port or path)"
  [[ "$admin_host" != "$host" ]] || die "--admin-host must differ from the main host name"
fi
if [[ -n "$admin_port" ]]; then
  if ! [[ "$admin_port" =~ ^[1-9][0-9]{0,4}$ ]] || (( admin_port > 65535 )); then die "'$admin_port' is not a port number"; fi
  [[ "$admin_port" != 443 && "$admin_port" != 80 ]] || die "--admin-port must not be the main site's port"
fi
if [[ -n "$admin_bind" ]]; then
  # IPv4 only: Docker relays a port published on IPv6 through its port proxy,
  # and the console then sees the proxy instead of the client (and refuses it).
  if ! [[ "$admin_bind" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] ||
    (( BASH_REMATCH[1] > 255 || BASH_REMATCH[2] > 255 || BASH_REMATCH[3] > 255 || BASH_REMATCH[4] > 255 )); then
    die "--admin-bind: '$admin_bind' is not an IPv4 address (an address of this host, e.g. a VPN address; IPv6 is not supported)"
  fi
  [[ "$admin_bind" != 0.0.0.0 ]] || die "--admin-bind 0.0.0.0 publishes the console on every interface; name one private or VPN address of this host"
fi
if [[ -n "$admin_cidrs" ]]; then
  [[ -z "$admin_public" ]] || die "--admin-cidrs and --admin-public are exclusive"
  for c in $admin_cidrs; do
    [[ "$c" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]] || die "--admin-cidrs: '$c' is not an IP address or CIDR"
  done
fi
if [[ -n "$acme_email" ]]; then
  [[ "$acme_email" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] || die "'$acme_email' is not an e-mail address"
fi

secret() { # secret <bytes>: hex from the system CSPRNG
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1"
  else
    od -An -tx1 -N "$1" /dev/urandom | tr -d ' \n'
  fi
}

base62() { # base62 <length>: letters and digits from the system CSPRNG
  local out=""
  while (( ${#out} < $1 )); do
    out+="$(head -c 256 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
  done
  printf '%s' "${out:0:$1}"
}

umask 077
tmp="$(mktemp "$here/.env.XXXXXX")"
trap 'rm -f "$tmp"' EXIT
cp "$example" "$tmp"

set_value() { # set_value <NAME> <value>: replace the NAME= line, comment included
  local name="$1" value="$2"
  grep -qE "^${name}=" "$tmp" || die "$example has no ${name}= line"
  # Values are hex, host names or e-mail addresses: no "|" or "&" to escape.
  sed -i -E "s|^${name}=.*$|${name}=${value}|" "$tmp"
}

set_value OPENCTEM_VERSION "$version"
set_value OPENCTEM_HOSTNAME "$host"
if [[ -n "$acme_email" ]]; then
  set_value OPENCTEM_TLS_MODE acme
  set_value ACME_EMAIL "$acme_email"
  # No internal CA in this mode: the bundled sensor trusts the gateway's public certificate.
  printf 'SENSOR_CA_CERT_FILE=\n' >> "$tmp"
fi
set_value OPENCTEM_ADMIN_SITE "$admin_site"
[[ -z "$admin_host" ]] || set_value OPENCTEM_ADMIN_HOST "$admin_host"
[[ -z "$admin_port" ]] || set_value OPENCTEM_ADMIN_PORT "$admin_port"
[[ "$admin_site" != port ]] || set_value OPENCTEM_ADMIN_BIND "${admin_bind:-127.0.0.1}"
[[ -z "$admin_public" ]] || admin_cidrs="0.0.0.0/0 ::/0"
# Spaces in the value: replace the whole line (checked above: no "|" or "&").
[[ -z "$admin_cidrs" ]] || sed -i -E "s|^OPENCTEM_ADMIN_ALLOWED_CIDRS=.*$|OPENCTEM_ADMIN_ALLOWED_CIDRS=${admin_cidrs}|" "$tmp"
# The console's public origin, the WebAuthn relying party of its security keys.
if [[ "$admin_site" = host ]]; then
  set_value OPENCTEM_ADMIN_PUBLIC_URL "https://$admin_host"
elif [[ "$admin_site" = port ]]; then
  set_value OPENCTEM_ADMIN_PUBLIC_URL "https://$host:${admin_port:-8443}"
fi
set_value DB_SUPERUSER_PASSWORD "$(secret 24)"
set_value DB_MIGRATE_PASSWORD "$(secret 24)"
set_value DB_ADMIN_PASSWORD "$(secret 24)"
set_value DB_PASSWORD "$(secret 24)"
set_value REDIS_PASSWORD "$(secret 24)"
set_value APP_ENCRYPTION_KEY "$(secret 32)"
set_value FINGERPRINT_KEY "$(secret 32)"
set_value METRICS_TOKEN "$(secret 32)"
# The bundled shared sensor's single-use enrollment token
# (docker-compose.sensor.yml): octe_ and 49 base62 characters.
set_value SENSOR_INSTANCE_ENROLLMENT_TOKEN "octe_$(base62 49)"
# The installation's own Tenable.sc connector's single-use organization
# enrollment token (docker-compose.tenable-connector.yml).
set_value TENABLE_CONNECTOR_ENROLLMENT_TOKEN "octe_$(base62 49)"
# The optional relay sensor's own token (docker-compose.relay-sensor.yml).
set_value SENSOR_RELAY_ENROLLMENT_TOKEN "octe_$(base62 49)"
# --set values last: they win over the defaults and the generated values.
for kv in ${extra[@]+"${extra[@]}"}; do
  env_put "$tmp" "${kv%%=*}" "${kv#*=}"
done
# What the bundled Tenable.sc connector refuses besides the stack's own
# networks, unless --set gave a list.
if ! env_has "$tmp" TENABLE_CONNECTOR_DENY_EXTRA; then
  deny="$(host_deny_ranges)"
  [[ -z "$deny" ]] || env_put "$tmp" TENABLE_CONNECTOR_DENY_EXTRA "$deny"
fi

chmod 600 "$tmp"
mv "$tmp" "$env_file"
trap - EXIT

# Where backup.sh writes its status and the API reads it: created now, by this
# user, so that Docker does not create it owned by root at the first start.
status_dir="$(env_get "$env_file" BACKUP_STATUS_DIR)"
status_dir="${status_dir:-./backup-status}"
[[ "$status_dir" == /* ]] || status_dir="$here/${status_dir#./}"
if [[ ! -d "$status_dir" ]]; then
  mkdir -p "$status_dir" && chmod 0755 "$status_dir"
  [[ "$(id -u)" -ne 0 ]] || chown --reference="$here" "$status_dir"
fi

# The bundled shared sensor's local policy (docker-compose.sensor.yml): a
# copy of the example the operator edits; never overwritten.
if [[ ! -e "$here/sensor/sensor-policy.yaml" && -f "$here/sensor/sensor-policy.example.yaml" ]]; then
  install -m 0644 "$here/sensor/sensor-policy.example.yaml" "$here/sensor/sensor-policy.yaml"
fi
port="${admin_port:-8443}"
console="https://$host:$port/"
[[ -z "$admin_host" ]] || console="https://$admin_host/"
reach="from private networks only (loopback, 10/8, 172.16/12, 192.168/16, IPv6 ULA)"
[[ -z "$admin_cidrs" ]] || reach="from $admin_cidrs"
[[ -z "$admin_public" ]] || reach="from EVERY network (--admin-public)"
if [[ "$admin_site" = off ]]; then
  console_msg="Platform console: off (--admin-site off)."
else
  console_msg="Platform console: $console, $reach.
From outside those networks, use your VPN"
  if [[ "$admin_site" = port && ( -z "$admin_bind" || "$admin_bind" == 127.* ) ]]; then
    console_msg="Platform console: $console, published on this host's loopback only
(OPENCTEM_ADMIN_BIND=127.0.0.1; --admin-bind <address> for a private or VPN
address of this host), $reach.
Reach it with an SSH tunnel, e.g.:
  ssh -L $port:127.0.0.1:$port you@$host   then open https://localhost:$port/
For production, give the console its own DNS name (--admin-host): the
browser then isolates it from the main site entirely."
    if [[ -n "$admin_cidrs$admin_public" ]]; then
      console_msg="$console_msg
--admin-cidrs/--admin-public only widen who may use it once reached: to reach it
from those networks, also publish it there with --admin-bind <address>."
    fi
  elif [[ "$admin_site" = port ]]; then
    console_msg="Platform console: $console, published on $admin_bind, $reach.
From outside those networks, use your VPN.
For production, give the console its own DNS name (--admin-host): the
browser then isolates it from the main site entirely."
  else
    console_msg="$console_msg."
  fi
fi

cat <<MSG
Wrote $env_file (mode 0600) for https://$host, release $version, with generated secrets.
Back up APP_ENCRYPTION_KEY from it now: without that key the stored
credentials cannot be decrypted.

$console_msg

Next:
  docker compose up -d
  docker compose run --rm api -check-config   # optional preflight

Then create the first platform administrator and organization (runs as the
database schema owner from .env, which the running API never receives):
  docker compose run --rm bootstrap-admin -email=admin@example.com \\
    -backup-email=breakglass@example.com \\
    -org-name="Example Corp" -org-owner-email=owner@example.com

Optional bundled shared sensor (enrolls with SENSOR_INSTANCE_ENROLLMENT_TOKEN):
  docker compose -f docker-compose.yml -f docker-compose.sensor.yml up -d

The installation's own Tenable.sc connector ("This platform" in the Tenable.sc
integration dialog; idle until the organization chooses it):
  add docker-compose.tenable-connector.yml to the files.

Optional feed relay sensor (no tools; relays the signed feeds, enrolls with
SENSOR_RELAY_ENROLLMENT_TOKEN): add docker-compose.relay-sensor.yml to the files.
MSG
