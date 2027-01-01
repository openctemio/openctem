#!/usr/bin/env bash
# Unit tests for the gateway entrypoint's console peer policy
# (admin_peer_policy): which direct peers the console site refuses, derived
# from a stub `ip` that prints fixed busybox output. No Docker, no network.
# Run: bash server/deploy/gateway/entrypoint.test.sh
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
pass=0 failed=0
ok() { echo "ok:   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/bin" "$root/noip" "$root/data" "$root/config"
# busybox `ip -o addr` and `ip route` output of a Compose gateway container.
cat >"$root/bin/ip" <<'STUB'
#!/bin/sh
case "$*" in
"-o -4 addr show scope global") printf '%s\n' '2: eth0    inet 172.30.80.10/24 brd 172.30.80.255 scope global eth0\       valid_lft forever preferred_lft forever' ;;
"-o -6 addr show scope global") [ -z "${STUB_V6:-}" ] || printf '%s\n' '2: eth0    inet6 fd00:30::10/64 scope global flags 02 \       valid_lft forever preferred_lft forever' ;;
"-4 route show default") echo "default via 172.30.80.1 dev eth0 " ;;
"-6 route show default") [ -z "${STUB_V6:-}" ] || echo "default via fd00:30::1 dev eth0  metric 1024" ;;
esac
STUB
chmod +x "$root/bin/ip"
for t in sh awk tr id find cat head grep; do
	p="$(command -v "$t")" && ln -sf "$p" "$root/noip/$t"
done

# run <PATH> <env...>: prints "deny|host|trusted" and stderr to $root/err.
run() {
	local path="$1"
	shift
	# The inner shell expands the variables the entrypoint exported.
	# shellcheck disable=SC2016
	env -i PATH="$path" XDG_DATA_HOME="$root/data" XDG_CONFIG_HOME="$root/config" OPENCTEM_CA_EXPORT_DIR="$root/none" \
		OPENCTEM_HOSTNAME=gateway.test OPENCTEM_ADMIN_SITE=port "$@" \
		sh "$src/entrypoint.sh" sh -c 'printf "%s|%s|%s" "$OPENCTEM_ADMIN_RELAY_DENY" "$OPENCTEM_ADMIN_HOST_PEERS" "$OPENCTEM_ADMIN_TRUSTED_PEERS"' 2>"$root/err"
}
P="$root/bin:/usr/bin:/bin"
none=255.255.255.255/32
expect() { # expect <description> <want> <got>
	if [ "$3" = "$2" ]; then ok "$1"; else bad "$1: got '$3', want '$2'"; fi
}
warned() { # warned <description> <pattern>
	if grep -q "$2" "$root/err"; then ok "$1"; else bad "$1: no warning matching '$2' in: $(cat "$root/err")"; fi
}

# In a container (KUBERNETES_SERVICE_HOST stands in for /.dockerenv here).
got="$(run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_BIND=127.0.0.1)"
expect "loopback bind: own network denied, the host (bridge gateway) accepted" "172.30.80.10/24|172.30.80.1|$none" "$got"

got="$(run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_BIND=127.0.0.1 STUB_V6=1)"
expect "loopback bind with IPv6: both networks denied, both gateways accepted" "172.30.80.10/24 fd00:30::10/64|172.30.80.1 fd00:30::1|$none" "$got"

got="$(run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_BIND=10.0.0.5)"
expect "private IPv4 bind: the bridge gateway is a relay too" "172.30.80.10/24|$none|$none" "$got"

got="$(run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1)"
expect "bind unknown (Helm, all-in-one): no host exception" "172.30.80.10/24|$none|$none" "$got"

got="$(run "$P" OPENCTEM_TLS_MODE=http OPENCTEM_ALLOW_PLAIN_HTTP=true KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_BIND=127.0.0.1)"
expect "http mode: no host exception even on loopback" "172.30.80.10/24|$none|$none" "$got"
warned "http mode without trusted proxies says the console refuses forwarded requests" "refuses requests forwarded by a proxy"

got="$(run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_BIND=127.0.0.1 OPENCTEM_TRUSTED_PROXIES="172.30.80.20/32 10.1.0.0/16")"
expect "trusted proxies are passed to the console site" "172.30.80.10/24|172.30.80.1|172.30.80.20/32 10.1.0.0/16" "$got"

got="$(run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_SITE=host OPENCTEM_ADMIN_HOST=admin.test OPENCTEM_ADMIN_BIND=127.0.0.1 GATEWAY_BIND=0.0.0.0)"
expect "host mode: the main port's bind decides, a loopback console bind grants nothing" "172.30.80.10/24|$none|$none" "$got"
got="$(run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_SITE=host OPENCTEM_ADMIN_HOST=admin.test GATEWAY_BIND=127.0.0.1)"
expect "host mode with the main port on loopback: the host is accepted" "172.30.80.10/24|172.30.80.1|$none" "$got"

got="$(run "$P" OPENCTEM_TLS_MODE=internal OPENCTEM_ADMIN_BIND=127.0.0.1)"
expect "outside a container (binary install): nothing denied by default" "$none|$none|$none" "$got"

got="$(run "$P" OPENCTEM_TLS_MODE=internal OPENCTEM_ADMIN_RELAY_DENY="192.168.50.0/24")"
expect "explicit deny list outside a container" "192.168.50.0/24|$none|$none" "$got"

got="$(run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_RELAY_DENY=none)"
expect "none switches it off" "$none|$none|$none" "$got"
warned "none in a container warns" "OPENCTEM_ADMIN_RELAY_DENY=none"

run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_BIND=:: >/dev/null
warned "every-interface bind warns" "published on every interface"
run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_BIND=0.0.0.0 >/dev/null
warned "0.0.0.0 bind warns" "published on every interface"
run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_BIND=2001:db8::5 >/dev/null
warned "IPv6 bind warns that clients arrive from the bridge gateway" "an IPv6 address"

if run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_RELAY_DENY="10.0.0.0/8 office" >/dev/null; then
	bad "a deny list that is not CIDRs was accepted"
else
	ok "a deny list that is not CIDRs is refused"
fi
if run "$root/noip" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 >/dev/null; then
	bad "auto without the ip command was accepted (it would deny nothing)"
else
	ok "auto without the ip command is refused (fail closed)"
fi
got="$(run "$P" OPENCTEM_TLS_MODE=internal KUBERNETES_SERVICE_HOST=1 OPENCTEM_ADMIN_SITE=off)"
expect "console site off: no policy needed" "||" "$got"

# Which names the console answers: its own and localhost, nothing else.
names() { # names <env...>: prints "<names file>|<localhost address>|<names>"
	# shellcheck disable=SC2016
	env -i PATH="$P" XDG_DATA_HOME="$root/data" XDG_CONFIG_HOME="$root/config" OPENCTEM_CA_EXPORT_DIR="$root/none" \
		OPENCTEM_HOSTNAME=gateway.test OPENCTEM_ADMIN_SITE=port "$@" \
		sh "$src/entrypoint.sh" sh -c 'printf "%s|%s|%s" "$OPENCTEM_ADMIN_NAMES_FILE" "$OPENCTEM_ADMIN_LOCAL_ADDRESS" "$OPENCTEM_ADMIN_NAMES"' 2>"$root/err"
}
expect "port mode: localhost answers on the console port" "localhost.names|https://localhost:8443|gateway.test localhost" \
	"$(names OPENCTEM_TLS_MODE=internal)"
expect "port mode: localhost follows OPENCTEM_ADMIN_PORT" "localhost.names|https://localhost:9443|gateway.test localhost" \
	"$(names OPENCTEM_TLS_MODE=internal OPENCTEM_ADMIN_PORT=9443)"
expect "a platform installed as localhost has one site for it" "others.names|https://localhost:8443|localhost" \
	"$(names OPENCTEM_TLS_MODE=internal OPENCTEM_HOSTNAME=LocalHost)"
expect "the main site published on another port changes nothing" "localhost.names|https://localhost:8443|gateway.test localhost" \
	"$(names OPENCTEM_TLS_MODE=internal GATEWAY_HTTPS_PORT=9443)"
expect "host mode on a platform installed as localhost: no second site for it" "off.site||admin.test" \
	"$(names OPENCTEM_TLS_MODE=internal OPENCTEM_HOSTNAME=localhost OPENCTEM_ADMIN_SITE=host OPENCTEM_ADMIN_HOST=admin.test)"
expect "no console site: nothing for localhost" "off.site||" \
	"$(names OPENCTEM_TLS_MODE=internal OPENCTEM_HOSTNAME=localhost OPENCTEM_ADMIN_SITE=off)"
for port in 443 80 9443; do
	if names OPENCTEM_TLS_MODE=internal GATEWAY_HTTPS_PORT=9443 OPENCTEM_ADMIN_PORT="$port" >/dev/null; then
		bad "the console on port $port, a port of the main site, was accepted"
	else
		ok "the console on port $port, a port of the main site, is refused"
	fi
done
expect "host mode: the console's own name only" "off.site||admin.test" \
	"$(names OPENCTEM_TLS_MODE=internal OPENCTEM_ADMIN_SITE=host OPENCTEM_ADMIN_HOST=admin.test)"
expect "plain http: the names are checked in the one site" "off.site||gateway.test localhost" \
	"$(names OPENCTEM_TLS_MODE=http OPENCTEM_ALLOW_PLAIN_HTTP=true)"
expect "plain http: the name in the public address counts too" "off.site||gateway.test console.example.com localhost" \
	"$(names OPENCTEM_TLS_MODE=http OPENCTEM_ALLOW_PLAIN_HTTP=true OPENCTEM_ADMIN_PUBLIC_URL=https://Console.example.com:8443)"
# An install without either name worked before the names were checked: it goes
# on answering every name, and is told which setting to add. One name set is
# enough to be strict.
any_name() { # any_name <env...>: prints the peers that may use any name
	# shellcheck disable=SC2016
	env -i PATH="$P" XDG_DATA_HOME="$root/data" XDG_CONFIG_HOME="$root/config" OPENCTEM_CA_EXPORT_DIR="$root/none" \
		OPENCTEM_TLS_MODE=http OPENCTEM_ALLOW_PLAIN_HTTP=true OPENCTEM_ADMIN_SITE=port "$@" \
		sh "$src/entrypoint.sh" sh -c 'printf "%s" "$OPENCTEM_ADMIN_ANY_NAME_PEERS"' 2>"$root/err"
}
expect "plain http with no name set: every name answers" "0.0.0.0/0 ::/0" "$(any_name)"
warned "and a warning names the setting" "WARNING: .*OPENCTEM_ADMIN_PUBLIC_URL"
expect "plain http with the platform's name: strict" "$none" "$(any_name OPENCTEM_HOSTNAME=gateway.test)"
if grep -q "every host name" "$root/err"; then bad "a strict console warned about names"; else ok "and no warning"; fi
expect "plain http with the public address only: strict" "$none" "$(any_name OPENCTEM_ADMIN_PUBLIC_URL=https://console.example.com)"
expect "plain http with its own host name: strict" "$none" "$(any_name OPENCTEM_ADMIN_SITE=host OPENCTEM_ADMIN_HOST=admin.test)"
expect "a TLS mode is always strict" "$none" "$(any_name OPENCTEM_TLS_MODE=internal OPENCTEM_HOSTNAME=gateway.test)"
expect "console site off: no names" "off.site||" "$(names OPENCTEM_TLS_MODE=internal OPENCTEM_ADMIN_SITE=off)"
if names OPENCTEM_TLS_MODE=http OPENCTEM_ALLOW_PLAIN_HTTP=true OPENCTEM_ADMIN_PUBLIC_URL='https://a.test}' >/dev/null; then
	bad "a public address that is not a host name was accepted"
else
	ok "a public address that is not a host name is refused"
fi

# Outside the internal mode the gateway names its own root, so the API stops
# offering the copy an earlier internal mode left in the CA directory.
ca="$root/ca" cadata="$root/cadata" certs="$root/certs"
pki="$cadata/caddy/pki/authorities/local"
list="$ca/platform-ca-exclude.sha256"
mkdir -p "$ca" "$pki" "$certs"
echo x >"$certs/tls.crt"
echo x >"$certs/tls.key"
pem() { printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(printf '%s' "$1" | base64)"; }
pem "the gateway root, DER bytes" >"$pki/root.crt"
own_sum="$(printf '%s' "the gateway root, DER bytes" | sha256sum)"
own_sum="${own_sum%% *}"
pem "the operator's own root" >"$ca/openctem-root-ca.crt"
cp "$ca/openctem-root-ca.crt" "$root/operator.crt"

start() { # start <mode> [env...]: run the entrypoint with a CA directory
	local mode="$1"
	shift
	run "$P" OPENCTEM_TLS_MODE="$mode" OPENCTEM_CA_EXPORT_DIR="$ca" XDG_DATA_HOME="$cadata" OPENCTEM_CERT_DIR="$certs" \
		ACME_EMAIL=ops@gateway.test OPENCTEM_ALLOW_PLAIN_HTTP=true OPENCTEM_ADMIN_SITE=off "$@" >/dev/null
}
listed() { cat "$list" 2>/dev/null || echo none; }

for mode in acme files http; do
	rm -f "$list"
	if start "$mode"; then ok "$mode mode starts"; else bad "$mode mode did not start: $(cat "$root/err")"; fi
	expect "$mode mode lists the gateway's own root" "$own_sum" "$(listed)"
done
expect "the list is world readable" 644 "$(stat -c %a "$list" 2>/dev/null || true)"
if cmp -s "$ca/openctem-root-ca.crt" "$root/operator.crt"; then ok "the CA file is untouched"; else bad "the CA file changed"; fi
inode="$(stat -c %i "$list" 2>/dev/null || true)"
start files || true
expect "a second start changes nothing" "$inode" "$(stat -c %i "$list" 2>/dev/null || true)"

echo keep >"$ca/other.pem"
start internal || true
expect "internal mode removes the list" none "$(listed)"
expect "and nothing else" keep "$(cat "$ca/other.pem" 2>/dev/null)"
for _ in $(seq 1 50); do
	cmp -s "$pki/root.crt" "$ca/openctem-root-ca.crt" && break
	sleep 0.1
done
if cmp -s "$pki/root.crt" "$ca/openctem-root-ca.crt"; then ok "internal mode exports the root again"; else bad "internal mode did not export the root"; fi

for unreadable in "" "not a certificate" "$(pem one; pem two)"; do
	rm -f "$list"
	printf '%s\n' "$unreadable" >"$pki/root.crt"
	if start files; then ok "an unusable root does not stop the gateway"; else bad "an unusable root stopped the gateway: $(cat "$root/err")"; fi
	expect "and nothing is listed" none "$(listed)"
	warned "and it says so" "platform-ca-exclude.sha256 not written"
done

pem "the gateway root, DER bytes" >"$pki/root.crt"
mkdir "$list.tmp"
if start files; then ok "a failed write does not stop the gateway"; else bad "a failed write stopped the gateway: $(cat "$root/err")"; fi
expect "and nothing is listed" none "$(listed)"
warned "and it says so" "platform-ca-exclude.sha256 not written"
rmdir "$list.tmp"

rm "$pki/root.crt"
start files || true
expect "no built-in root yet: nothing listed" none "$(listed)"

echo "passed $pass, failed $failed"
[ "$failed" -eq 0 ]
