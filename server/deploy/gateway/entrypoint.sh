#!/bin/sh
# OpenCTEM gateway entrypoint: check the settings, export the internal CA's
# root certificate for sensors (TLS mode `internal`; in the other modes, list
# that root so the API does not offer a copy left behind), then run Caddy.
#
# Portable: the same Caddyfile and script serve the Compose `gateway` service
# and an image that runs the API, the web UI and Caddy together. Paths and
# upstreams come from the environment:
#   OPENCTEM_GATEWAY_DIR    Caddyfile + modes/          (default /etc/caddy)
#   OPENCTEM_CA_EXPORT_DIR  where the root CA is copied (default /ca; skipped
#                           when the directory does not exist)
#   OPENCTEM_CERT_DIR       TLS mode files: cert + key  (default /certs)
#   XDG_DATA_HOME           Caddy's storage             (default /data)
#   OPENCTEM_API_UPSTREAM   API address                 (Caddyfile default api:8080)
#   OPENCTEM_WEB_UPSTREAM   web UI address              (Caddyfile default web:3000)
# Arguments, when given, replace the final `caddy run` (e.g. a process
# supervisor that starts Caddy itself); the checks and CA export still run.
set -eu

gateway_dir="${OPENCTEM_GATEWAY_DIR:-/etc/caddy}"
ca_dir="${OPENCTEM_CA_EXPORT_DIR:-/ca}"
data_dir="${XDG_DATA_HOME:-/data}"

die() {
	echo "openctem-gateway: $*" >&2
	exit 64
}

mode="${OPENCTEM_TLS_MODE:-}"
case "$mode" in
internal | acme | files | http) ;;
"") die "OPENCTEM_TLS_MODE is not set (internal | acme | files | http)" ;;
*) die "OPENCTEM_TLS_MODE=$mode is not one of: internal, acme, files, http" ;;
esac

if [ "$mode" != http ] && [ -z "${OPENCTEM_HOSTNAME:-}" ]; then
	die "OPENCTEM_HOSTNAME is not set (the DNS name or IP address clients use)"
fi

case "$mode" in
acme)
	[ -n "${ACME_EMAIL:-}" ] || die "TLS mode acme needs ACME_EMAIL (Let's Encrypt account contact)"
	;;
files)
	cert_dir="${OPENCTEM_CERT_DIR:-/certs}"
	cert="$cert_dir/${TLS_CERT_FILE:-tls.crt}"
	key="$cert_dir/${TLS_KEY_FILE:-tls.key}"
	[ -r "$cert" ] || die "TLS mode files: certificate $cert is missing or unreadable (mount your certificate directory at $cert_dir)"
	[ -r "$key" ] || die "TLS mode files: private key $key is missing or unreadable"
	;;
http)
	if [ "${OPENCTEM_ALLOW_PLAIN_HTTP:-}" != "true" ]; then
		die "TLS mode http serves OpenCTEM WITHOUT encryption. Use it only behind a proxy that terminates TLS, and confirm with OPENCTEM_ALLOW_PLAIN_HTTP=true"
	fi
	echo "openctem-gateway: WARNING: plain HTTP mode. Passwords, session cookies and sensor keys cross the network unencrypted unless a TLS proxy sits in front of this gateway." >&2
	if [ -z "${OPENCTEM_TRUSTED_PROXIES:-}" ]; then
		echo "openctem-gateway: WARNING: OPENCTEM_TRUSTED_PROXIES is not set, so the audit log will record the front proxy's address instead of the client's." >&2
		if [ "${OPENCTEM_ADMIN_SITE:-off}" != off ]; then
			echo "openctem-gateway: WARNING: the platform console refuses requests forwarded by a proxy until OPENCTEM_TRUSTED_PROXIES lists that proxy." >&2
		fi
	fi
	;;
esac

# Which header a trusted front proxy carries the client address in. Only
# headers a proxy sets for the client are accepted: a free-form name would let
# a typo (or a header the client controls end to end) decide the address.
# Empty means the default, as Caddy would otherwise read an empty list.
client_ip_headers="${OPENCTEM_CLIENT_IP_HEADERS:-X-Forwarded-For}"
for h in $client_ip_headers; do
	case "$(printf '%s' "$h" | tr '[:upper:]' '[:lower:]')" in
	x-forwarded-for | cf-connecting-ip | true-client-ip) ;;
	*) die "OPENCTEM_CLIENT_IP_HEADERS: $h is not one of: X-Forwarded-For, Cf-Connecting-Ip, True-Client-Ip (space-separated, tried in order)" ;;
	esac
done
export OPENCTEM_CLIENT_IP_HEADERS="$client_ip_headers"
if [ "$client_ip_headers" != X-Forwarded-For ] && [ -z "${OPENCTEM_TRUSTED_PROXIES:-}" ]; then
	echo "openctem-gateway: WARNING: OPENCTEM_CLIENT_IP_HEADERS=$client_ip_headers has no effect without OPENCTEM_TRUSTED_PROXIES (the proxy that sets it)" >&2
fi

# Sensor protocol v3 gRPC binding (RFC-059 §5): layer-4 routing on this
# port to the API's mTLS listener, by the sensor ALPN id (alpn) or by the
# ALPN id and a dedicated sensor host name (passthrough).
need_layer4() {
	[ "$mode" != http ] || die "OPENCTEM_SENSOR_GATEWAY=$1 needs a TLS mode (the gateway must see the TLS ClientHello to route it)"
	caddy list-modules 2>/dev/null | grep -q '^layer4$' ||
		die "OPENCTEM_SENSOR_GATEWAY=$1 needs the gateway image with the layer4 module (deploy/gateway/Dockerfile, docker-compose.sensor-passthrough.yml)"
}
case "${OPENCTEM_SENSOR_GATEWAY:-off}" in
off) ;;
alpn)
	need_layer4 alpn
	[ -z "${SENSOR_PUBLIC_HOSTNAME:-}" ] ||
		echo "openctem-gateway: SENSOR_PUBLIC_HOSTNAME is ignored with OPENCTEM_SENSOR_GATEWAY=alpn; use passthrough to also route that host name" >&2
	;;
passthrough)
	sensor_host="${SENSOR_PUBLIC_HOSTNAME:-}"
	[ -n "$sensor_host" ] || die "OPENCTEM_SENSOR_GATEWAY=passthrough needs SENSOR_PUBLIC_HOSTNAME (the DNS name sensors dial for gRPC, without a port); for the ALPN routing alone use alpn"
	case "$sensor_host" in
	*:* | */* | *" "*) die "SENSOR_PUBLIC_HOSTNAME=$sensor_host must be a host name only (no port, path or space)" ;;
	esac
	[ "$sensor_host" != "${OPENCTEM_HOSTNAME:-}" ] || die "SENSOR_PUBLIC_HOSTNAME must differ from OPENCTEM_HOSTNAME: the gateway routes the sensor host by its name (SNI); for one host name use alpn"
	need_layer4 passthrough
	;;
*) die "OPENCTEM_SENSOR_GATEWAY=${OPENCTEM_SENSOR_GATEWAY} is not one of: off, alpn, passthrough" ;;
esac

# Which direct peers the console site accepts (admin/on.site).
#
# Inside a container every direct peer on one of the container's own networks
# is a relay, not the client: Docker's port proxy and the bridge gateway, a
# host or container proxy, or another service of the stack. Their private
# addresses must not count as "a client on a private network", so the console
# refuses them unless they are trusted proxies (OPENCTEM_TRUSTED_PROXIES).
# One exception keeps an SSH tunnel or a browser on the host working: with
# the console port published on loopback (OPENCTEM_ADMIN_BIND=127.0.0.1, the
# Compose default) only the host itself can reach the port, so the bridge
# gateway (the host, as the container sees it) is accepted. Not in TLS mode
# http, where the gateway always sits behind a proxy.
#
#   OPENCTEM_ADMIN_RELAY_DENY  auto (default inside a container: the
#                              container's own networks), none, or CIDRs
#   OPENCTEM_ADMIN_BIND        the host address the console port is published
#                              on (port mode; passed by the Compose file)
#   GATEWAY_BIND               the main port's host address (host mode)
#
# Exports OPENCTEM_ADMIN_RELAY_DENY, OPENCTEM_ADMIN_HOST_PEERS and
# OPENCTEM_ADMIN_TRUSTED_PEERS for admin/on.site. A matcher needs at least
# one range, so an empty list is the limited broadcast address, which is
# never a TCP peer.
no_peer=255.255.255.255/32
in_container() {
	[ -f /.dockerenv ] || [ -f /run/.containerenv ] || [ -n "${KUBERNETES_SERVICE_HOST:-}" ]
}
# Networks of this container's interfaces (CIDR with the interface address,
# e.g. 172.30.80.10/24, which matches the whole network) and its default
# gateways, from `ip` (busybox or iproute2).
own_networks() {
	{
		ip -o -4 addr show scope global
		ip -o -6 addr show scope global
	} 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "inet" || $i == "inet6") print $(i + 1) }'
}
default_gateways() {
	{
		ip -4 route show default
		ip -6 route show default
	} 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "via") print $(i + 1) }'
}
check_cidr_list() { # check_cidr_list <variable name> <list>
	for c in $2; do
		case "$c" in
		*[!0-9a-fA-F:./]* | "") die "$1: $c is not an IP address or CIDR (space-separated)" ;;
		esac
	done
}
admin_peer_policy() {
	deny="${OPENCTEM_ADMIN_RELAY_DENY:-}"
	if [ -z "$deny" ]; then
		if in_container; then deny=auto; else deny=none; fi
	fi
	case "$deny" in
	none)
		deny=""
		if in_container; then
			echo "openctem-gateway: WARNING: OPENCTEM_ADMIN_RELAY_DENY=none: the platform console accepts direct peers on the container's own networks, whose addresses may stand for any client" >&2
		fi
		;;
	auto)
		command -v ip >/dev/null 2>&1 ||
			die "OPENCTEM_ADMIN_RELAY_DENY=auto needs the ip command to list this container's networks; install it, or list the networks in OPENCTEM_ADMIN_RELAY_DENY"
		deny="$(own_networks | tr '\n' ' ')"
		deny="${deny% }"
		[ -n "$deny" ] || die "OPENCTEM_ADMIN_RELAY_DENY=auto: this container has no network address to protect; list the networks in OPENCTEM_ADMIN_RELAY_DENY, or set none"
		;;
	*) check_cidr_list OPENCTEM_ADMIN_RELAY_DENY "$deny" ;;
	esac

	# The host address the console is published on: its own port's
	# (OPENCTEM_ADMIN_BIND) in port mode, the main port's (GATEWAY_BIND) in
	# host mode, where the console shares the main site's listener.
	if [ "$admin_site" = port ]; then
		bind="${OPENCTEM_ADMIN_BIND:-}"
	else
		bind="${GATEWAY_BIND:-}"
	fi
	host_peers=""
	case "$bind" in
	127.* | ::1 | "[::1]" | localhost)
		if [ "$mode" != http ] && [ -n "$deny" ] && command -v ip >/dev/null 2>&1; then
			host_peers="$(default_gateways | tr '\n' ' ')"
			host_peers="${host_peers% }"
		fi
		;;
	"" | 0.0.0.0) ;;
	*:*)
		echo "openctem-gateway: WARNING: the console is published on $bind, an IPv6 address: Docker relays IPv6 connections to the container through its port proxy, so every console client arrives from the bridge gateway, and the console refuses them. Publish the console on 127.0.0.1 or an IPv4 address." >&2
		;;
	esac
	case "$bind" in
	0.0.0.0 | :: | "[::]")
		[ "$admin_site" != port ] ||
			echo "openctem-gateway: WARNING: the console port is published on every interface (OPENCTEM_ADMIN_BIND=$bind); publish it on 127.0.0.1 (SSH tunnel) or a private or VPN address" >&2
		;;
	esac

	trusted="${OPENCTEM_TRUSTED_PROXIES:-}"
	export OPENCTEM_ADMIN_RELAY_DENY="${deny:-$no_peer}"
	export OPENCTEM_ADMIN_HOST_PEERS="${host_peers:-$no_peer}"
	export OPENCTEM_ADMIN_TRUSTED_PEERS="${trusted:-$no_peer}"
}

# Platform console site (RFC-022 revision 20): off, port (a second port of
# the main host name) or host (its own host name). Private networks only by
# default (OPENCTEM_ADMIN_ALLOWED_CIDRS, space-separated).
admin_site="${OPENCTEM_ADMIN_SITE:-off}"
scheme=https
[ "$mode" != http ] || scheme=http
case "$admin_site" in
off) export OPENCTEM_ADMIN_SITE_FILE=off ;;
port)
	admin_port="${OPENCTEM_ADMIN_PORT:-8443}"
	case "$admin_port" in
	'' | *[!0-9]*) die "OPENCTEM_ADMIN_PORT=$admin_port is not a port number" ;;
	esac
	[ "$admin_port" -ge 1 ] && [ "$admin_port" -le 65535 ] || die "OPENCTEM_ADMIN_PORT=$admin_port is not a port number"
	[ "$admin_port" != 443 ] && [ "$admin_port" != 80 ] || die "OPENCTEM_ADMIN_PORT must not be the main site's port"
	# The console port is published on the same host as the main site
	# (GATEWAY_HTTPS_PORT, passed by the compose file): the two must differ.
	[ "$admin_port" != "${GATEWAY_HTTPS_PORT:-443}" ] || die "OPENCTEM_ADMIN_PORT=$admin_port is also GATEWAY_HTTPS_PORT, the main site's published port; pick another console port"
	if [ "$mode" = http ]; then
		export OPENCTEM_ADMIN_ADDRESS="http://:$admin_port"
	else
		export OPENCTEM_ADMIN_ADDRESS="https://${OPENCTEM_HOSTNAME}:$admin_port"
	fi
	export OPENCTEM_ADMIN_SITE_FILE=on
	;;
host)
	admin_host="${OPENCTEM_ADMIN_HOST:-}"
	[ -n "$admin_host" ] || die "OPENCTEM_ADMIN_SITE=host needs OPENCTEM_ADMIN_HOST (the console's own DNS name, e.g. admin.example.com)"
	case "$admin_host" in
	*:* | */* | *" "*) die "OPENCTEM_ADMIN_HOST=$admin_host must be a host name only (no scheme, port, path or space)" ;;
	esac
	[ "$admin_host" != "${OPENCTEM_HOSTNAME:-}" ] || die "OPENCTEM_ADMIN_HOST must differ from OPENCTEM_HOSTNAME; for one host name use OPENCTEM_ADMIN_SITE=port"
	export OPENCTEM_ADMIN_ADDRESS="$scheme://$admin_host"
	export OPENCTEM_ADMIN_SITE_FILE=on
	;;
*) die "OPENCTEM_ADMIN_SITE=$admin_site is not one of: off, port, host" ;;
esac
# The names the console answers: its own and, on a port of its own, localhost
# (an SSH tunnel to a port published on loopback). Fixed here, never taken
# from a request; every other name is refused (admin/*.names, modes/http.admin).
admin_names="" admin_names_file=off.site admin_local=""
lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
case "$admin_site" in
port) admin_names="$(lower "${OPENCTEM_HOSTNAME:-}")" ;;
host) admin_names="$(lower "$admin_host")" ;;
esac
if [ "$admin_site" != off ] && [ "$mode" = http ]; then
	# Behind the operator's proxy the console may have another public name.
	public="${OPENCTEM_ADMIN_PUBLIC_URL:-}"
	public="${public#*://}"
	public="${public%%/*}"
	public="$(lower "${public%:*}")"
	case "$public" in
	*[!a-z0-9.-]*) die "OPENCTEM_ADMIN_PUBLIC_URL=$OPENCTEM_ADMIN_PUBLIC_URL must be scheme://host[:port] with a DNS name or an IPv4 address" ;;
	"" | "$admin_names") ;;
	*) admin_names="${admin_names:+$admin_names }$public" ;;
	esac
fi
# An install behind a proxy may have set neither name: checking them would lock
# its administrators out, so it answers every name, as it did before.
admin_any_name="$no_peer"
if [ "$admin_site" != off ] && [ -z "$admin_names" ]; then
	admin_any_name="0.0.0.0/0 ::/0"
	echo "openctem-gateway: WARNING: the platform console answers every host name. Set OPENCTEM_ADMIN_PUBLIC_URL to the console's address (scheme://host[:port]), so that it answers that name only." >&2
fi
if [ "$admin_site" = port ]; then
	case " $admin_names " in
	*" localhost "*) local_is_own=1 ;;
	*) local_is_own="" admin_names="${admin_names:+$admin_names }localhost" ;;
	esac
	if [ "$mode" != http ]; then
		admin_local="https://localhost:$admin_port"
		if [ -n "$local_is_own" ]; then admin_names_file=others.names; else admin_names_file=localhost.names; fi
	fi
fi
export OPENCTEM_ADMIN_NAMES="$admin_names"
export OPENCTEM_ADMIN_NAMES_FILE="$admin_names_file"
export OPENCTEM_ADMIN_ANY_NAME_PEERS="$admin_any_name"
export OPENCTEM_ADMIN_LOCAL_ADDRESS="$admin_local"
if [ -n "$admin_names" ]; then
	OPENCTEM_ADMIN_NAMES_REGEXP="(?i)^($(printf '%s' "$admin_names" | sed -e 's/\./[.]/g' -e 's/ /|/g'))(:[0-9]+)?\$"
	export OPENCTEM_ADMIN_NAMES_REGEXP
fi
if [ "$admin_site" != off ]; then
	cidrs="${OPENCTEM_ADMIN_ALLOWED_CIDRS:-127.0.0.0/8 ::1/128 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7}"
	for c in $cidrs; do
		case "$c" in
		*[!0-9a-fA-F:./]* | "") die "OPENCTEM_ADMIN_ALLOWED_CIDRS: $c is not an IP address or CIDR (space-separated)" ;;
		esac
	done
	export OPENCTEM_ADMIN_ALLOWED_CIDRS="$cidrs"
	case " $cidrs " in
	*" 0.0.0.0/0 "*) echo "openctem-gateway: WARNING: the platform console is reachable from every network (OPENCTEM_ADMIN_ALLOWED_CIDRS)" >&2 ;;
	esac
	admin_peer_policy
fi

# A non-root gateway needs its data and config directories (certificates, the
# internal CA, the ACME account, the autosaved config) to be its own. Volumes
# written by an older gateway that ran as root hold root-owned files it cannot
# read: say how to fix that instead of failing later with a TLS error.
uid="$(id -u)"
if [ "$uid" != 0 ]; then
	for d in "$data_dir" "${XDG_CONFIG_HOME:-/config}"; do
		[ -d "$d" ] || continue
		other="$(find "$d" ! -user "$uid" -print 2>/dev/null | head -n 1)"
		if [ -n "$other" ] || [ ! -w "$d" ]; then
			die "$d holds files not owned by uid $uid (${other:-$d}), left by a gateway that ran as root. Change their owner once, e.g.: docker compose run --rm --no-deps --user 0 --entrypoint chown gateway -R $uid:$(id -g) /data /config /ca (server/docs/deployment/docker.md, \"Gateway user\")"
		fi
	done
	if [ "$mode" = internal ] && [ -d "$ca_dir" ] && [ ! -w "$ca_dir" ]; then
		echo "openctem-gateway: WARNING: $ca_dir is not writable by uid $uid, so the internal CA root is not exported there; chown it to $uid:$(id -g)" >&2
	fi
fi

# The internal CA's root certificate, copied where the operator (and sensors)
# can read it. Caddy writes its copy 0600 under /data; sensors need a
# world-readable file. Written atomically, refreshed if the CA changes.
export_root_ca() {
	src="$data_dir/caddy/pki/authorities/local/root.crt"
	dst="$ca_dir/openctem-root-ca.crt"
	i=0
	while [ ! -s "$src" ]; do
		i=$((i + 1))
		[ "$i" -le 120 ] || {
			echo "openctem-gateway: internal CA root not created after 120s; not exported" >&2
			return 0
		}
		sleep 1
	done
	if ! cmp -s "$src" "$dst" 2>/dev/null; then
		cp "$src" "$dst.tmp" && chmod 0644 "$dst.tmp" && mv -f "$dst.tmp" "$dst" &&
			echo "openctem-gateway: internal CA root certificate exported to $dst (mounted from the host); sensors trust it through SSL_CERT_DIR (or SSL_CERT_FILE)"
	fi
}

# Outside the internal mode, the root an earlier internal mode exported stays in
# the CA directory, and the API would still name it as the platform's CA. Write
# the SHA-256 of this gateway's own root next to it: the API leaves the listed
# certificate out and keeps any other certificate (the operator's own CA). The
# list can only remove from what the API names. The CA file is never changed.
exclude="$ca_dir/platform-ca-exclude.sha256"
list_own_root() {
	src="$data_dir/caddy/pki/authorities/local/root.crt"
	[ -e "$src" ] || return 0
	body=""
	if [ -r "$src" ] && [ "$(grep -c -e '-----BEGIN ' "$src")" = 1 ]; then
		body="$(sed -n '/^-----BEGIN CERTIFICATE-----/,/^-----END CERTIFICATE-----/p' "$src" | sed '1d;$d' | tr -d '\r')"
	fi
	if [ -z "$body" ] || ! printf '%s\n' "$body" | base64 -d >/dev/null 2>&1; then
		echo "openctem-gateway: $exclude not written: $src is not one readable certificate" >&2
		return 0
	fi
	sum="$(printf '%s\n' "$body" | base64 -d | sha256sum)"
	sum="${sum%% *}"
	[ "$(cat "$exclude" 2>/dev/null)" != "$sum" ] || return 0
	if ! { printf '%s\n' "$sum" >"$exclude.tmp" && chmod 0644 "$exclude.tmp" && mv -f "$exclude.tmp" "$exclude"; }; then
		echo "openctem-gateway: $exclude not written: $ca_dir is not writable" >&2
	fi
}

if [ -d "$ca_dir" ]; then
	if [ "$mode" = internal ]; then
		rm -f "$exclude" || echo "openctem-gateway: cannot remove $exclude: the internal CA root will not be offered to sensors" >&2
		export_root_ca &
	else
		list_own_root
	fi
fi

if [ "$#" -gt 0 ]; then
	exec "$@"
fi
exec caddy run --config "$gateway_dir/Caddyfile" --adapter caddyfile
