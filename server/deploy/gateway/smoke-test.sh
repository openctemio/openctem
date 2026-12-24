#!/usr/bin/env bash
# Smoke test for the OpenCTEM gateway: validates the Caddyfile in every TLS
# mode, checks the entrypoint's refusals, then runs the gateway (TLS mode
# `internal`) against stub upstreams that answer "api", "web" or "console", and checks
# where each request lands. Then builds the gateway image with the layer4
# module (deploy/gateway/Dockerfile; or uses GATEWAY_L4_IMAGE) and checks the
# sensor ALPN and SNI routing next to the normal routing. Needs only Docker
# (and network access for the image build and openssl from apk).
#
#   deploy/gateway/smoke-test.sh
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
image="caddy:${CADDY_VERSION:-2.11.4-alpine}"
run="${SMOKE_PREFIX:-gwsmoke}-$$"
net="$run-net"
# The Caddyfile and the test certificate live in Docker volumes, not bind
# mounts: on a self-hosted runner the Docker daemon is a separate dind
# container that cannot see this checkout, so a bind mount would come up empty.
cfg="$run-cfg"
certs="$run-certs"
fail=0

cleanup() {
	docker rm -f "$run-cfgfill" "$run-gw" "$run-gwr" "$run-gwt" "$run-gwn" "$run-gwh" "$run-gwc" "$run-gwu" "$run-gwl4" "$run-gwa" "$run-gwb" "$run-gwf" "$run-gwp" "$run-gwq" "$run-gwnone" "$run-gwhost" "$run-gwports" "$run-api" "$run-web" "$run-console" "$run-mtls" >/dev/null 2>&1 || true
	docker network rm "$net" >/dev/null 2>&1 || true
	if [ -z "${GATEWAY_L4_IMAGE:-}" ]; then docker rmi "$run-l4" >/dev/null 2>&1 || true; fi
	docker volume rm "$cfg" "$certs" >/dev/null 2>&1 || true
}
trap cleanup EXIT

ok() { printf '  ok    %s\n' "$*"; }
bad() {
	printf '  FAIL  %s\n' "$*"
	fail=1
}

docker volume create "$cfg" >/dev/null
docker volume create "$certs" >/dev/null
docker create --name "$run-cfgfill" -v "$cfg:/etc/caddy" "$image" true >/dev/null
docker cp "$here/." "$run-cfgfill:/etc/caddy/" >/dev/null
docker rm "$run-cfgfill" >/dev/null
have_cert() { docker run --rm -v "$certs:/c:ro" --entrypoint test "$image" -s /c/tls.crt; }

echo "== Caddyfile validates in every TLS mode"
docker run --rm -v "$certs:/c" --entrypoint sh "$image" -c \
	'apk add -q --no-cache openssl >/dev/null 2>&1 || true; command -v openssl >/dev/null && openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=t -keyout /c/tls.key -out /c/tls.crt 2>/dev/null; chmod 0644 /c/*' ||
	true
for mode in internal acme files http; do
	if [ "$mode" = files ] && ! have_cert; then
		echo "  skip  files (no openssl available to make a test certificate)"
		continue
	fi
	if docker run --rm -e OPENCTEM_TLS_MODE="$mode" -e OPENCTEM_HOSTNAME=203.0.113.10 \
		-e ACME_EMAIL=ops@example.com -v "$cfg:/etc/caddy:ro" -v "$certs:/certs:ro" "$image" \
		caddy validate --config /etc/caddy/Caddyfile >/dev/null 2>&1; then
		ok "$mode"
	else
		bad "$mode does not validate"
	fi
done

echo "== Caddyfile validates with the console's own site, in every TLS mode"
for mode in internal acme files http; do
	if [ "$mode" = files ] && ! have_cert; then continue; fi
	addr="https://203.0.113.10:8443"
	[ "$mode" != http ] || addr="http://:8443"
	for a in "$addr" "https://admin.example.test"; do
		[ "$mode" != http ] || [ "$a" = "$addr" ] || a="http://admin.example.test"
		if docker run --rm -e OPENCTEM_TLS_MODE="$mode" -e OPENCTEM_HOSTNAME=203.0.113.10 -e ACME_EMAIL=ops@example.com \
			-e OPENCTEM_ADMIN_SITE_FILE=on -e OPENCTEM_ADMIN_ADDRESS="$a" \
			-v "$cfg:/etc/caddy:ro" -v "$certs:/certs:ro" "$image" \
			caddy validate --config /etc/caddy/Caddyfile >/dev/null 2>&1; then
			ok "$mode, console at $a"
		else
			bad "$mode with the console at $a does not validate"
		fi
	done
done

echo "== The configuration the entrypoint makes validates, in every TLS mode and console mode"
for mode in internal acme files http; do
	if [ "$mode" = files ] && ! have_cert; then continue; fi
	# <own name> <console mode> <the main site's published port>. Two sites with
	# one address stop Caddy, and localhost has an address of its own only when
	# it is not the platform's name.
	for h in "203.0.113.10 port 443" "ctem.example.test port 443" "ctem.example.test port 9443" \
		"localhost port 443" "LocalHost port 443" "localhost port 9443" \
		"ctem.example.test host 443" "localhost host 443" "ctem.example.test off 443" "localhost off 443"; do
		read -r name site published <<<"$h"
		if docker run --rm -e OPENCTEM_TLS_MODE="$mode" -e OPENCTEM_ALLOW_PLAIN_HTTP=true -e OPENCTEM_HOSTNAME="$name" \
			-e ACME_EMAIL=ops@example.com -e OPENCTEM_ADMIN_SITE="$site" -e OPENCTEM_ADMIN_HOST=admin.example.test \
			-e GATEWAY_HTTPS_PORT="$published" \
			-v "$cfg:/etc/caddy:ro" -v "$certs:/certs:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh \
			caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1; then
			ok "$mode, $h"
		else
			bad "$mode, $h does not validate"
		fi
	done
done

# Deployment kits and the Helm chart run TLS mode http with a copy of these
# files only. One more file here stops their gateway ("File to import not
# found") until every copy list has it.
echo "== TLS mode http needs no other file than the ones the kits copy"
kit_files="Caddyfile planes.caddy entrypoint.sh servers.common modes/http.global modes/http.site modes/http.admin sensors/off.wrappers admin/off.site admin/off.tenant admin/on.site admin/on.tenant"
for site in port host off; do
	# shellcheck disable=SC2016
	if out="$(docker run --rm -e OPENCTEM_TLS_MODE=http -e OPENCTEM_ALLOW_PLAIN_HTTP=true -e OPENCTEM_ADMIN_SITE="$site" \
		-e OPENCTEM_ADMIN_HOST=admin.example.test -e KIT_FILES="$kit_files" -v "$cfg:/src:ro" --entrypoint sh "$image" -ec '
			mkdir -p /tmp/kit/modes /tmp/kit/sensors /tmp/kit/admin
			for f in $KIT_FILES; do cp "/src/$f" "/tmp/kit/$f"; done
			sh /tmp/kit/entrypoint.sh caddy validate --config /tmp/kit/Caddyfile --adapter caddyfile' 2>&1)"; then
		ok "console site $site"
	else
		bad "console site $site: $(tail -n 1 <<<"$out")"
	fi
done

echo "== Entrypoint refuses unsafe or incomplete settings"
refuses() {
	local what="$1"
	shift
	if docker run --rm "$@" -v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh true >/dev/null 2>&1; then
		bad "$what was accepted"
	else
		ok "$what"
	fi
}
refuses "no TLS mode" -e OPENCTEM_HOSTNAME=x
refuses "unknown TLS mode" -e OPENCTEM_TLS_MODE=tls -e OPENCTEM_HOSTNAME=x
refuses "internal without hostname" -e OPENCTEM_TLS_MODE=internal
refuses "acme without ACME_EMAIL" -e OPENCTEM_TLS_MODE=acme -e OPENCTEM_HOSTNAME=x
refuses "files without a certificate" -e OPENCTEM_TLS_MODE=files -e OPENCTEM_HOSTNAME=x
refuses "plain http without opt-in" -e OPENCTEM_TLS_MODE=http
refuses "unknown sensor gateway mode" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_SENSOR_GATEWAY=tcp
refuses "sensor passthrough without its host name" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_SENSOR_GATEWAY=passthrough
refuses "sensor passthrough with a port in the host name" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_SENSOR_GATEWAY=passthrough -e SENSOR_PUBLIC_HOSTNAME=s.x:443
refuses "sensor passthrough on the platform host name" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_SENSOR_GATEWAY=passthrough -e SENSOR_PUBLIC_HOSTNAME=x
refuses "sensor passthrough without the layer4 module" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_SENSOR_GATEWAY=passthrough -e SENSOR_PUBLIC_HOSTNAME=s.x
refuses "unknown console site mode" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_ADMIN_SITE=public
refuses "console host mode without its host name" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_ADMIN_SITE=host
refuses "console host name equal to the main one" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_ADMIN_SITE=host -e OPENCTEM_ADMIN_HOST=x
refuses "console host name with a port" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_ADMIN_SITE=host -e OPENCTEM_ADMIN_HOST=admin.x:8443
refuses "console on the main port" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_PORT=443
refuses "console on the main site's published port" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_ADMIN_SITE=port -e GATEWAY_HTTPS_PORT=8443
refuses "console port out of range" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_PORT=70000
refuses "console relay deny list that is not CIDRs" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_ADMIN_SITE=port -e "OPENCTEM_ADMIN_RELAY_DENY=10.0.0.0/8 office"
refuses "console allow-list that is not CIDRs" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_ADMIN_SITE=port -e "OPENCTEM_ADMIN_ALLOWED_CIDRS=10.0.0.0/8 office"
if docker run --rm -e OPENCTEM_TLS_MODE=http -e OPENCTEM_ALLOW_PLAIN_HTTP=true -v "$cfg:/etc/caddy:ro" \
	--entrypoint sh "$image" /etc/caddy/entrypoint.sh true >/dev/null 2>&1; then
	ok "plain http with OPENCTEM_ALLOW_PLAIN_HTTP=true is accepted"
else
	bad "plain http with opt-in was refused"
fi

echo "== Routing (TLS mode internal, stub upstreams)"
docker network create "$net" >/dev/null
# Each stub echoes which upstream it is and the client-address headers it got.
# The padding makes the body long enough for the gateway to compress it.
pad="$(printf 'p%.0s' $(seq 1 1024))"
stub() {
	docker run -d --name "$run-$1" --network "$net" --network-alias "$1" "$image" \
		caddy respond --listen :8000 --header "Content-Type: application/json" \
		--body "$1 xrealip={http.request.header.X-Real-IP}| xff={http.request.header.X-Forwarded-For}| cfip={http.request.header.Cf-Connecting-Ip}| $pad" >/dev/null
}
stub api
stub web
stub console
docker run -d --name "$run-gw" --network "$net" \
	-e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=gateway.test \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null

probe() { # probe <expected api|web|404> <method> <path> [curl args...]
	local want="$1" method="$2" path="$3"
	shift 3
	local got
	got="$(docker run --rm --network "$net" curlimages/curl:latest -sk -m 5 -X "$method" \
		--resolve "gateway.test:443:$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${GW:-$run-gw}")" \
		-w ' %{http_code}' "$@" "https://gateway.test$path" 2>/dev/null || true)"
	local label
	case "$got" in
	api*" 200") label=api ;;
	web*" 200") label=web ;;
	*" 404") label=404 ;;
	*) label="?($got)" ;;
	esac
	if [ "$label" = "$want" ]; then ok "${GW:+[l4] }$method $path $* -> $want"; else bad "${GW:+[l4] }$method $path $* -> $label, want $want"; fi
}

for _ in $(seq 1 30); do
	docker run --rm --network "$net" curlimages/curl:latest -sk -m 2 -o /dev/null \
		--resolve "gateway.test:443:$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run-gw")" \
		https://gateway.test/health >/dev/null 2>&1 && break
	sleep 1
done

# Each plane the gateway sends straight to the API (planes.caddy, generated
# from the API's plane table).
probe api GET /api/v1/agent/heartbeat
probe api PUT /api/v2/sensor/results/r1/segments/0
probe api POST /api/v3/sensor/openctem.sensor.v3.SensorService/Heartbeat
probe api POST /api/v1/validation/evidence
probe api GET /scim/v2/Users
probe api POST /api/v1/mcp
probe api POST /api/v1/webhooks/incoming/github
probe api POST /hooks/github
probe api POST /api/v1/auth/saml/acme/acs
probe api GET /api/v1/auth/saml/acme/metadata
probe api POST /api/v1/auth/sso-test/okta
probe api GET /api/v1/auth/sso-test/okta/callback
probe api POST /api/v1/auth/backchannel-logout
probe api GET /api/v1/ws
probe api POST /api/v1/ci/oidc/exchange
probe api POST /api/v1/ci/runs/r1/results -H "Authorization: Bearer run-token"
probe api GET /health
probe api GET /openapi.yaml
probe api GET /docs
# Browser planes reach the API only by credential, never by path.
probe web GET /api/v1/validation/coverage -H "Cookie: auth_token=abc"
probe web POST /api/v1/auth/login
probe web GET /api/v1/me/permissions -H "Cookie: auth_token=abc"
probe web GET /api/v1/admin/tenants
probe web GET /api/v1/admin/tenants -H "Cookie: admin_session=abc"
# The stale protocol-v0 rule is gone (the API serves none of these).
probe web POST /api/v1/platform/poll
probe web GET /api/v1/platform/stats -H "Cookie: auth_token=abc"
probe api GET /api/v1/findings -H "Authorization: Bearer oct_example"
probe api GET /api/v1/findings -H "X-API-Key: oct_example"
probe api GET /api/v1/findings -H "Authorization: Bearer eyJ.token"
probe web GET /api/v1/findings -H "Authorization: Bearer eyJ.token" -H "Cookie: auth_token=abc"
probe web GET /api/v1/findings -H "Cookie: auth_token=abc"
probe web GET /api/v1/agents
probe web GET /api/auth/refresh
probe web GET /
probe web GET /login
probe 404 GET /metrics
probe 404 GET /metrics -H "Authorization: Bearer oct_example"
probe 404 GET /ready
probe 404 GET /ready/detail
probe 404 GET /debug/pprof/
probe 404 GET /debug

echo "== Health listener on :2020 (plain HTTP, in-network only, proxies nothing)"
gwip2020="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run-gw")"
h2020() { # h2020 <path>: "<body> <status>" from the gateway's :2020 listener
	docker run --rm --network "$net" curlimages/curl:latest -s -m 5 -w ' %{http_code}' "http://$gwip2020:2020$1" 2>/dev/null || true
}
expect() { if [ "$3" = "$2" ]; then ok "$1"; else bad "$1: got '$3', want '$2'"; fi; }
expect ":2020/health answers 200 ok" "ok 200" "$(h2020 /health)"
for p in / /api/v1/findings /login /metrics /health/x; do
	got="$(h2020 "$p")"
	case "$got" in
	*" 404") case "$got" in api* | web* | console*) bad ":2020$p reached an upstream: $got" ;; *) ok ":2020$p is 404, not proxied" ;; esac ;;
	*) bad ":2020$p -> $got, want 404" ;;
	esac
done

echo "== Client address is set by the gateway, not the client"
body="$(docker run --rm --network "$net" curlimages/curl:latest -sk -m 5 \
	--resolve "gateway.test:443:$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run-gw")" \
	-H 'X-Real-IP: 6.6.6.6' -H 'X-Forwarded-For: 6.6.6.6' https://gateway.test/health)"
case "$body" in
*"xrealip=6.6.6.6"*) bad "client-supplied X-Real-IP reached the API: $body" ;;
*"xrealip="[0-9]*) ok "X-Real-IP overwritten ($body)" ;;
*) bad "unexpected: $body" ;;
esac

echo "== The console on its own site (OPENCTEM_ADMIN_SITE=port), private networks only"
subnet="$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$net")"
docker run -d --name "$run-gwa" --network "$net" \
	-e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=gateway.test \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 -e OPENCTEM_CONSOLE_UPSTREAM=console:8000 \
	-e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_ALLOWED_CIDRS="$subnet" -e OPENCTEM_TRUSTED_PROXIES="$subnet" \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
# Same network, but an allow-list the test client is not in. The test client
# is a container on the gateway's own network, which the console refuses as a
# relay unless it is a trusted proxy: these two gateways trust the network.
docker run -d --name "$run-gwb" --network "$net" \
	-e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=gateway.test \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 -e OPENCTEM_CONSOLE_UPSTREAM=console:8000 \
	-e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_ALLOWED_CIDRS="192.0.2.0/24" -e OPENCTEM_TRUSTED_PROXIES="$subnet" \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
console() { # console <gateway> <port> <method> <path> [curl args...]: prints "<body> <code>"
	local gw="$1" port="$2" method="$3" path="$4"
	shift 4
	docker run --rm --network "$net" curlimages/curl:latest -sk -m 5 -X "$method" \
		--resolve "gateway.test:$port:$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$gw")" \
		-w ' %{http_code}' "$@" "https://gateway.test:$port$path" 2>/dev/null || true
}
for _ in $(seq 1 30); do
	case "$(console "$run-gwa" 8443 GET /)" in *" 200") break ;; esac
	sleep 1
done
expect() { # expect <label> <glob> <got>
	# shellcheck disable=SC2254 # the pattern is the point
	case "$3" in $2) ok "$1" ;; *) bad "$1: got ${3%% p*}" ;; esac
}
expect "console site serves the console service at its root" "console *200" "$(console "$run-gwa" 8443 GET /)"
expect "console site serves the console's pages" "console *200" "$(console "$run-gwa" 8443 GET /organizations)"
expect "console site proxies the console API through the console service" "console *200" "$(console "$run-gwa" 8443 POST /api/v1/admin/auth/login)"
expect "console site passes the client address on" "console xrealip=*200" "$(console "$run-gwa" 8443 GET /)"
expect "console site never serves /metrics" "* 404" "$(console "$run-gwa" 8443 GET /metrics)"
expect "main site never reaches the console service" "web *200" "$(console "$run-gwa" 443 GET /organizations)"
expect "main site has no console API" "* 404" "$(console "$run-gwa" 443 GET /api/v1/admin/tenants -H 'Cookie: admin_session=abc')"
expect "main site has no console API, even for a token client" "* 404" "$(console "$run-gwa" 443 GET /api/v1/admin/tenants -H 'Authorization: Bearer eyJ.token')"
for p in "/api/v1//admin/tenants" "/api/v1/./admin/tenants" "/api/v1/x/../admin/tenants" "/api/v1%2Fadmin/tenants"; do
	expect "main site has no console API as $p either" "* 404" "$(console "$run-gwa" 443 GET "$p" --path-as-is)"
done
expect "main site still serves the tenant UI" "web *200" "$(console "$run-gwa" 443 GET /login)"
expect "console site refuses a network outside the allow-list" "* 403" "$(console "$run-gwb" 8443 GET /)"
expect "the allow-list does not apply to the main site" "web *200" "$(console "$run-gwb" 443 GET /login)"

echo "== The console answers its own name and localhost, and no other host name"
# at <gateway> <scheme://host:port> [curl args...]: prints "<body> <code>"; the
# name in the URL (TLS name and Host header) is sent to that gateway.
at() {
	local gw="$1" url="$2" hp
	shift 2
	hp="${url#*://}" hp="${hp%%/*}"
	docker run --rm --network "$net" curlimages/curl:latest -sk -m 5 \
		--connect-to "$hp:$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$gw"):${hp##*:}" \
		-w ' %{http_code}' "$@" "$url" 2>/dev/null || true
}
expect "localhost serves the console" "console *200" "$(at "$run-gwa" https://localhost:8443/)"
expect "localhost serves the console API through the console service" "console *200" \
	"$(at "$run-gwa" https://localhost:8443/api/v1/admin/auth/login -X POST)"
expect "localhost never serves /metrics" "* 404" "$(at "$run-gwa" https://localhost:8443/metrics)"
expect "localhost obeys the allow-list" "* 403" "$(at "$run-gwb" https://localhost:8443/)"
case "$(at "$run-gwa" https://localhost:8443/ -D - | tr '[:upper:]' '[:lower:]')" in
*strict-transport-security*) bad "HSTS sent for localhost: it would bind every other local site of the administrator" ;;
*"console "*) ok "localhost gets no HSTS" ;;
*) bad "localhost: no answer to read the headers of" ;;
esac
# A name that resolves to the tunnel (DNS rebinding) gets no TLS; a wrong
# Host header inside a good TLS session gets 421 and never the console.
expect "another TLS name is refused" " 000" "$(at "$run-gwa" https://rebind.example.test:8443/)"
for h in rebind.example.test:8443 127.0.0.1:8443 localhost.example.test:8443 sub.localhost:8443; do
	expect "Host $h is refused" "*421" "$(at "$run-gwa" https://gateway.test:8443/ -H "Host: $h")"
	expect "Host $h over the localhost name is refused" "*421" "$(at "$run-gwa" https://localhost:8443/ -H "Host: $h")"
done
expect "a forwarded host does not make another name good" "*421" \
	"$(at "$run-gwa" https://localhost:8443/ -H 'Host: rebind.example.test:8443' -H 'X-Forwarded-Host: gateway.test')"
# The main site does not answer on localhost, so a console cookie of
# localhost has no main site to go to; on the shared name the console's
# path (the cookie's path) ends at the gateway.
expect "the main site does not answer on localhost" "Not found here.* 421" "$(at "$run-gwa" https://localhost:443/login -H 'Cookie: admin_session=abc')"
expect "the console's cookie path ends at the gateway on the main site" " 404" \
	"$(at "$run-gwa" https://gateway.test:443/api/v1/admin/tenants -H 'Cookie: admin_session=abc')"

# The same in the other TLS modes: a certificate from the built-in CA for
# localhost next to the operator's own; plain HTTP behind a trusted proxy.
if have_cert; then
	docker run -d --name "$run-gwf" --network "$net" \
		-e OPENCTEM_TLS_MODE=files -e OPENCTEM_HOSTNAME=gateway.test \
		-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 -e OPENCTEM_CONSOLE_UPSTREAM=console:8000 \
		-e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_ALLOWED_CIDRS="$subnet" -e OPENCTEM_TRUSTED_PROXIES="$subnet" \
		-v "$cfg:/etc/caddy:ro" -v "$certs:/certs:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
fi
docker run -d --name "$run-gwp" --network "$net" \
	-e OPENCTEM_TLS_MODE=http -e OPENCTEM_ALLOW_PLAIN_HTTP=true -e OPENCTEM_HOSTNAME=gateway.test \
	-e OPENCTEM_ADMIN_PUBLIC_URL=https://console.example.test \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 -e OPENCTEM_CONSOLE_UPSTREAM=console:8000 \
	-e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_ALLOWED_CIDRS="$subnet" -e OPENCTEM_TRUSTED_PROXIES="$subnet" \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
docker run -d --name "$run-gwq" --network "$net" \
	-e OPENCTEM_TLS_MODE=http -e OPENCTEM_ALLOW_PLAIN_HTTP=true -e OPENCTEM_HOSTNAME=gateway.test \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 -e OPENCTEM_CONSOLE_UPSTREAM=console:8000 \
	-e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_ALLOWED_CIDRS="$subnet" -e OPENCTEM_ADMIN_RELAY_DENY=none \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
# No name set at all: an install from before the names were checked.
docker run -d --name "$run-gwnone" --network "$net" \
	-e OPENCTEM_TLS_MODE=http -e OPENCTEM_ALLOW_PLAIN_HTTP=true \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 -e OPENCTEM_CONSOLE_UPSTREAM=console:8000 \
	-e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_ALLOWED_CIDRS="$subnet" -e OPENCTEM_TRUSTED_PROXIES="$subnet" \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
# Behind a proxy with a host name for each site.
docker run -d --name "$run-gwhost" --network "$net" \
	-e OPENCTEM_TLS_MODE=http -e OPENCTEM_ALLOW_PLAIN_HTTP=true -e OPENCTEM_HOSTNAME=gateway.test \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 -e OPENCTEM_CONSOLE_UPSTREAM=console:8000 \
	-e OPENCTEM_ADMIN_SITE=host -e OPENCTEM_ADMIN_HOST=admin.example.test -e OPENCTEM_ADMIN_PUBLIC_URL=https://admin.example.test \
	-e OPENCTEM_ADMIN_ALLOWED_CIDRS="$subnet" -e OPENCTEM_TRUSTED_PROXIES="$subnet" \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
sleep 5
if have_cert; then
	expect "files: the console's own name" "console *200" "$(at "$run-gwf" https://gateway.test:8443/)"
	expect "files: localhost serves the console" "console *200" "$(at "$run-gwf" https://localhost:8443/)"
	got="$(docker run --rm --network "$net" --entrypoint sh "$image" -c \
		"apk add -q --no-cache openssl >/dev/null 2>&1; echo | openssl s_client -connect $run-gwf:8443 -servername localhost 2>/dev/null | openssl x509 -noout -ext subjectAltName" | tr -d '\n')"
	expect "files: localhost has its own certificate" "*DNS:localhost*" "$got"
	expect "files: another Host is refused" "*421" "$(at "$run-gwf" https://gateway.test:8443/ -H 'Host: rebind.example.test')"
fi
for h in gateway.test:8443 console.example.test localhost:8443 GATEWAY.test; do
	expect "plain http: Host $h serves the console" "console *200" "$(at "$run-gwp" http://gateway.test:8443/ -H "Host: $h")"
done
expect "plain http: a trusted proxy names the host it was asked for" "console *200" \
	"$(at "$run-gwp" http://gateway.test:8443/ -H 'Host: 10.0.0.5:8443' -H 'X-Forwarded-Host: console.example.test')"
expect "plain http: another Host is refused" "*421" "$(at "$run-gwp" http://gateway.test:8443/ -H 'Host: rebind.example.test')"
expect "plain http: another forwarded host is refused" "*421" \
	"$(at "$run-gwp" http://gateway.test:8443/ -H 'Host: 10.0.0.5' -H 'X-Forwarded-Host: consoleXexample.test')"
expect "plain http: an untrusted client cannot name the host" "*421" \
	"$(at "$run-gwq" http://gateway.test:8443/ -H 'Host: rebind.example.test' -H 'X-Forwarded-Host: gateway.test')"

for h in 10.0.0.5:8443 whatever.example.test; do
	expect "plain http with no name set: Host $h still serves the console" "console *200" \
		"$(at "$run-gwnone" http://gateway.test:8443/ -H "Host: $h")"
done
expect "plain http with no name set: the log names the setting" "*WARNING*OPENCTEM_ADMIN_PUBLIC_URL*" \
	"$(docker logs "$run-gwnone" 2>&1 | grep 'every host name')"
expect "plain http, a console host name: it serves the console" "console *200" "$(at "$run-gwhost" http://admin.example.test:80/)"
expect "plain http, a console host name: the console API" "console *200" \
	"$(at "$run-gwhost" http://admin.example.test:80/api/v1/admin/auth/login -X POST)"
expect "plain http, a console host name: the main name stays the main site" "web *200" "$(at "$run-gwhost" http://gateway.test:80/login)"
expect "plain http, a console host name: another name never reaches the console" "web *200" "$(at "$run-gwhost" http://rebind.example.test:80/login)"

echo "== The console refuses relays on its own network and untrusted forwarders"
# Default allow-list (172.16.0.0/12 includes the test network), no trusted
# proxy: a peer on the gateway's own network is a relay, whatever its address.
for bind in 10.0.0.5 127.0.0.1; do
	docker rm -f "$run-gwr" >/dev/null 2>&1 || true
	docker run -d --name "$run-gwr" --network "$net" \
		-e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=gateway.test \
		-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 -e OPENCTEM_CONSOLE_UPSTREAM=console:8000 \
		-e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_BIND="$bind" \
		-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
	for _ in $(seq 1 30); do
		case "$(console "$run-gwr" 443 GET /login)" in *" 200") break ;; esac
		sleep 1
	done
	expect "console bound to $bind: another container on the network is refused as a relay" "*relay address* 403" "$(console "$run-gwr" 8443 GET /)"
	expect "console bound to $bind: a relay cannot claim a client address" "*relay address* 403" "$(console "$run-gwr" 8443 GET / -H 'X-Forwarded-For: 10.1.1.1')"
	expect "console bound to $bind: the main site is unaffected" "web *200" "$(console "$run-gwr" 443 GET /login)"
done
# The host exception is the container's default gateway, and only with a
# loopback bind (the last gateway above).
gw_seen="$(docker exec "$run-gwr" sh -c 'ip -4 route show default' | awk '{print $3}')"
gw_env="$(docker run --rm --network "$net" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_BIND=127.0.0.1 \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh sh -c 'echo "$OPENCTEM_ADMIN_HOST_PEERS"' 2>/dev/null)"
expect "loopback bind accepts the bridge gateway (the host) only" "$gw_seen" "$gw_env"

# The test network as the trusted front proxy: the forwarded client decides.
docker run -d --name "$run-gwt" --network "$net" \
	-e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=gateway.test \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 -e OPENCTEM_CONSOLE_UPSTREAM=console:8000 \
	-e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_BIND=10.0.0.5 -e OPENCTEM_TRUSTED_PROXIES="$subnet" \
	-e OPENCTEM_ADMIN_ALLOWED_CIDRS="192.0.2.0/24 10.0.0.0/8" \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
# Relay deny switched off, no trusted proxy: forwarded requests are refused.
docker run -d --name "$run-gwn" --network "$net" \
	-e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=gateway.test \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 -e OPENCTEM_CONSOLE_UPSTREAM=console:8000 \
	-e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_RELAY_DENY=none -e OPENCTEM_ADMIN_ALLOWED_CIDRS="$subnet" \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
for g in "$run-gwt" "$run-gwn"; do
	for _ in $(seq 1 30); do
		case "$(console "$g" 443 GET /login)" in *" 200") break ;; esac
		sleep 1
	done
done
expect "trusted proxy forwards an allowed client" "console *200" "$(console "$run-gwt" 8443 GET / -H 'X-Forwarded-For: 192.0.2.7')"
expect "trusted proxy forwards a private client in the allow-list" "console *200" "$(console "$run-gwt" 8443 GET / -H 'X-Forwarded-For: 10.1.1.1')"
expect "trusted proxy forwards a client outside the allow-list" "* 403" "$(console "$run-gwt" 8443 GET / -H 'X-Forwarded-For: 198.51.100.1')"
expect "untrusted forwarder is refused" "*untrusted proxy* 403" "$(console "$run-gwn" 8443 GET / -H 'X-Forwarded-For: 10.1.1.1')"
expect "untrusted forwarder is refused (Forwarded)" "*untrusted proxy* 403" "$(console "$run-gwn" 8443 GET / -H 'Forwarded: for=10.1.1.1')"
expect "a direct client that forwards nothing still passes the allow-list" "console *200" "$(console "$run-gwn" 8443 GET /)"

echo "== Behind a trusted front proxy, the client is the right-most untrusted X-Forwarded-For entry"
# TLS mode http, with the whole test network as the "front proxy". A front
# proxy that appends keeps whatever the client typed on the left; only the
# entry the proxy appended (right-most) may become X-Real-IP.
docker run -d --name "$run-gwh" --network "$net" \
	-e OPENCTEM_TLS_MODE=http -e OPENCTEM_ALLOW_PLAIN_HTTP=true -e OPENCTEM_TRUSTED_PROXIES="$subnet" \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
gwhip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run-gwh")"
body=""
for _ in $(seq 1 30); do
	body="$(docker run --rm --network "$net" curlimages/curl:latest -s -m 2 \
		-H 'X-Real-IP: 6.6.6.6' -H 'X-Forwarded-For: 6.6.6.6, 198.51.100.9' "http://$gwhip/health" 2>/dev/null || true)"
	[ -n "$body" ] && break
	sleep 1
done
case "$body" in
*"xrealip=198.51.100.9|"*) ok "X-Real-IP is the proxy-appended client" ;;
*) bad "X-Real-IP should be 198.51.100.9 (right-most untrusted), got: ${body%% p*}" ;;
esac
# The API reads X-Forwarded-For first and knows only the gateway, not the
# proxies in front of it: the gateway must hand it the resolved client alone,
# not the front proxy's list with that proxy's address appended (which made
# every request look like it came from the proxy).
case "$body" in
*"xff=198.51.100.9|"*) ok "X-Forwarded-For to the API is the resolved client alone" ;;
*) bad "X-Forwarded-For to the API should be 198.51.100.9 alone, got: ${body%% p*}" ;;
esac

echo "== OPENCTEM_CLIENT_IP_HEADERS=Cf-Connecting-Ip (Cloudflare Tunnel)"
refuses "an unknown client address header" -e OPENCTEM_TLS_MODE=http -e OPENCTEM_ALLOW_PLAIN_HTTP=true -e OPENCTEM_CLIENT_IP_HEADERS="X-Client-Ip"
# gwc trusts the test network (the tunnel connector); gwu trusts nobody, so
# every peer is untrusted there.
cfgw() { # cfgw <name> <trusted proxies>
	docker run -d --name "$run-$1" --network "$net" \
		-e OPENCTEM_TLS_MODE=http -e OPENCTEM_ALLOW_PLAIN_HTTP=true -e OPENCTEM_TRUSTED_PROXIES="$2" \
		-e OPENCTEM_CLIENT_IP_HEADERS=Cf-Connecting-Ip \
		-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 \
		-v "$cfg:/etc/caddy:ro" --entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
	docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run-$1"
}
viacf() { # viacf <gateway ip> <headers...>: what the API stub got
	local ip="$1" out=""
	shift
	for _ in $(seq 1 30); do
		out="$(docker run --rm --network "$net" curlimages/curl:latest -s -m 2 "$@" "http://$ip/health" 2>/dev/null || true)"
		[ -n "$out" ] && break
		sleep 1
	done
	printf '%s' "${out%% p*}"
}
gwcip="$(cfgw gwc "$subnet")"
gwuip="$(cfgw gwu 127.0.0.1/32)"
# What the Cloudflare edge sends through the tunnel when the visitor typed its
# own X-Forwarded-For: the edge appends the visitor, and sets Cf-Connecting-Ip.
body="$(viacf "$gwcip" -H 'Cf-Connecting-Ip: 203.0.113.7' -H 'X-Forwarded-For: 6.6.6.6, 203.0.113.7' -H 'Cf-Ray: 0-TEST')"
case "$body" in
*"xrealip=203.0.113.7| xff=203.0.113.7| cfip=|"*) ok "tunnel: the visitor address reaches the API, Cf-Connecting-Ip not passed on" ;;
*) bad "tunnel: want xrealip=xff=203.0.113.7 and no cfip, got: $body" ;;
esac
body="$(viacf "$gwcip" -H 'X-Forwarded-For: 6.6.6.6')"
case "$body" in
*"xrealip=6.6.6.6"* | *"xff=6.6.6.6"*) bad "tunnel without Cf-Connecting-Ip: X-Forwarded-For was believed: $body" ;;
*"xrealip="[0-9]*) ok "tunnel without Cf-Connecting-Ip: the peer address, not X-Forwarded-For" ;;
*) bad "unexpected: $body" ;;
esac
body="$(viacf "$gwuip" -H 'Cf-Connecting-Ip: 6.6.6.6' -H 'True-Client-Ip: 6.6.6.6' -H 'X-Forwarded-For: 6.6.6.6' -H 'X-Real-IP: 6.6.6.6')"
case "$body" in
*6.6.6.6*) bad "untrusted peer: a spoofed client address reached the API: $body" ;;
*"xrealip="[0-9]*"| cfip=|"*) ok "untrusted peer: spoofed Cf-Connecting-Ip/X-Forwarded-For ignored and not passed on" ;;
*) bad "unexpected: $body" ;;
esac

echo "== Response headers"
hdrs="$(docker run --rm --network "$net" curlimages/curl:latest -skI -m 5 \
	--resolve "gateway.test:443:$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run-gw")" \
	https://gateway.test/login | tr -d '\r')"
header_present() { grep -qi "^$1" <<<"$hdrs"; }
if header_present 'strict-transport-security: max-age=31536000'; then ok "HSTS"; else bad "HSTS missing"; fi
if header_present 'x-content-type-options: nosniff'; then ok "nosniff"; else bad "nosniff missing"; fi
if header_present 'server:'; then bad "Server header present"; else ok "no Server header"; fi
if header_present 'via:'; then bad "Via header present"; else ok "no Via header"; fi

echo "== Compression"
encoding() { # encoding <method> <path>: the Content-Encoding the gateway answers with
	docker run --rm --network "$net" curlimages/curl:latest -sk -m 5 -o /dev/null -X "$1" \
		-H 'Accept-Encoding: zstd, gzip' -H 'Authorization: Bearer x' -w '%header{content-encoding}' \
		--resolve "gateway.test:443:$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run-gw")" \
		"https://gateway.test$2" 2>/dev/null || true
}
got="$(encoding GET /api/v1/findings)"
if [ "$got" = zstd ]; then ok "GET JSON compressed ($got)"; else bad "GET JSON not compressed ('$got')"; fi
for req in "POST /api/v1/findings" "GET /api/v1/auth/me" "GET /api/v2/sensor/hello" "GET /oauth/authorize"; do
	got="$(encoding ${req% *} ${req#* })"
	if [ -z "$got" ]; then ok "$req not compressed"; else bad "$req compressed ($got)"; fi
done

echo "== The access log never records an invitation token"
# Links emailed before RFC-041 and the deprecated API aliases carry the token
# in the path; the gateway's access log replaces it.
invtok="Zm9vYmFyYmF6cXV4cXV1eGNvcmdlZ3JhdWx0Z2FycGx5d2FsZG8"
probe web GET "/invitations/$invtok"
probe web GET "/api/v1/invitations/$invtok/preview"
probe web POST /api/v1/invitations/lookup
probe api GET "/api/v1/ws?ticket=$invtok&x=1"
sleep 1
gwlog="$(docker logs "$run-gw" 2>&1)"
if grep -q "$invtok" <<<"$gwlog"; then
	bad "an invitation token reached the access log"
else
	ok "no invitation token in the access log"
fi
if grep -q "/invitations/REDACTED" <<<"$gwlog" && grep -q "/api/v1/invitations/REDACTED/preview" <<<"$gwlog"; then
	ok "token paths logged as REDACTED"
else
	bad "token paths not logged as REDACTED"
fi
if grep -q "/api/v1/ws?ticket=REDACTED&x=1" <<<"$gwlog"; then
	ok "WebSocket ticket logged as REDACTED"
else
	bad "WebSocket ticket not logged as REDACTED"
fi
if grep -q "/api/v1/invitations/lookup" <<<"$gwlog"; then
	ok "body routes logged as is"
else
	bad "/api/v1/invitations/lookup missing from the access log"
fi

echo "== Plain HTTP only redirects to HTTPS"
gwip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run-gw")"
for path in /login /api/v1/agent/heartbeat; do
	got="$(docker run --rm --network "$net" curlimages/curl:latest -s -m 5 -o /dev/null \
		--resolve "gateway.test:80:$gwip" -w '%{http_code} %{redirect_url}' "http://gateway.test$path" 2>/dev/null || true)"
	if [ "$got" = "308 https://gateway.test$path" ]; then ok "http $path -> $got"; else bad "http $path -> '$got', want 308 https://gateway.test$path"; fi
done

# The console's answer for localhost adds no port, and no redirect a name
# without a site does not get as well. Mode http has no HTTPS port at all.
echo "== localhost opens no port and no redirect of its own, in every TLS mode"
for mode in internal files http acme; do
	if [ "$mode" = files ] && ! have_cert; then continue; fi
	docker rm -f "$run-gwports" >/dev/null 2>&1 || true
	docker run -d --name "$run-gwports" -e OPENCTEM_TLS_MODE="$mode" -e OPENCTEM_ALLOW_PLAIN_HTTP=true \
		-e OPENCTEM_HOSTNAME=gateway.test -e ACME_EMAIL=ops@example.com -e ACME_CA=https://127.0.0.1:1/directory \
		-e OPENCTEM_ADMIN_SITE=port -v "$cfg:/etc/caddy:ro" -v "$certs:/certs:ro" \
		--entrypoint sh "$image" /etc/caddy/entrypoint.sh >/dev/null
	want="80 443 2019 2020 8443"
	if [ "$mode" = http ]; then want="80 2019 2020 8443"; fi
	for _ in $(seq 1 15); do
		got="$(docker exec "$run-gwports" netstat -ltn 2>/dev/null | awk '/LISTEN/ { n = split($4, a, ":"); print a[n] }' | sort -un | xargs || true)"
		if [ "$got" = "$want" ]; then break; fi
		sleep 1
	done
	if [ "$got" = "$want" ]; then ok "$mode listens on $got"; else bad "$mode listens on '$got', want '$want'"; fi
	plain() { # plain <host>: what port 80 answers for this name, the name itself written as HOST
		docker run --rm --network "container:$run-gwports" curlimages/curl:latest -s -m 5 -o /dev/null \
			--resolve "$1:80:127.0.0.1" -w '%{http_code} %{redirect_url}' "http://$1/login" 2>/dev/null | sed "s/$1/HOST/" || true
	}
	other="$(plain other.example.test)"
	got="$(plain localhost)"
	if [ -n "$got" ] && [ "$got" = "$other" ]; then ok "$mode: port 80 treats localhost as any other name ($got)"; else bad "$mode: port 80 answers localhost with '$got', another name with '$other'"; fi
done

echo "== Internal CA created"
ca="$(docker exec "$run-gw" sh -c 'ls -l /data/caddy/pki/authorities/local/root.crt' 2>/dev/null || true)"
if [ -n "$ca" ]; then ok "root CA created"; else bad "root CA not created"; fi

echo "== Gateway image with the layer4 module: sensor ALPN and SNI routing (RFC-059 §5)"
l4image="${GATEWAY_L4_IMAGE:-}"
if [ -z "$l4image" ]; then
	l4image="$run-l4"
	# The build downloads Caddy and its modules; one retry covers a proxy
	# hiccup, and a failure prints the build's own error (quiet mode hides it).
	buildlog="$(mktemp)"
	if ! docker build --progress=plain -t "$l4image" "$here" >"$buildlog" 2>&1 &&
		! docker build --progress=plain -t "$l4image" "$here" >"$buildlog" 2>&1; then
		tail -60 "$buildlog" >&2
		rm -f "$buildlog"
		echo "gateway layer4 image build failed" >&2
		exit 1
	fi
	rm -f "$buildlog"
fi
for sg in alpn passthrough; do
	if docker run --rm -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=203.0.113.10 \
		-e OPENCTEM_SENSOR_GATEWAY="$sg" -e SENSOR_PUBLIC_HOSTNAME=sensors.example.test \
		-v "$cfg:/etc/caddy:ro" "$l4image" caddy validate --config /etc/caddy/Caddyfile >/dev/null 2>&1; then
		ok "OPENCTEM_SENSOR_GATEWAY=$sg validates"
	else
		bad "OPENCTEM_SENSOR_GATEWAY=$sg does not validate"
	fi
done
refuses "sensor alpn without the layer4 module" -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_SENSOR_GATEWAY=alpn
if docker run --rm -e OPENCTEM_TLS_MODE=http -e OPENCTEM_ALLOW_PLAIN_HTTP=true -e OPENCTEM_SENSOR_GATEWAY=alpn \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$l4image" /etc/caddy/entrypoint.sh true >/dev/null 2>&1; then
	bad "sensor alpn in plain HTTP mode was accepted"
else
	ok "sensor alpn in plain HTTP mode"
fi
if docker run --rm -e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=x -e OPENCTEM_SENSOR_GATEWAY=alpn \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$l4image" /etc/caddy/entrypoint.sh true >/dev/null 2>&1; then
	ok "sensor alpn on the layer4 image is accepted"
else
	bad "sensor alpn on the layer4 image was refused"
fi

# A stand-in for the API's mTLS listener: records the raw bytes it receives
# (one file per connection), so a passed-through connection shows the PROXY
# protocol v2 signature (it ends in "QUIT") and the untouched ClientHello.
docker run -d --name "$run-mtls" --network "$net" --network-alias mtls --entrypoint sh "$image" -c \
	'i=0; while :; do i=$((i+1)); nc -l -p 9443 -w 3 >"/tmp/conn.$i" 2>/dev/null; done' >/dev/null
# Run as server/deploy/docker-compose.yml runs it: non-root, no capability,
# no-new-privileges, ports below 1024 opened by the namespaced sysctl.
docker run -d --name "$run-gwl4" --network "$net" \
	--cap-drop ALL --security-opt no-new-privileges:true --sysctl net.ipv4.ip_unprivileged_port_start=0 \
	-e OPENCTEM_TLS_MODE=internal -e OPENCTEM_HOSTNAME=gateway.test \
	-e OPENCTEM_SENSOR_GATEWAY=passthrough -e SENSOR_PUBLIC_HOSTNAME=sensors.gateway.test -e SENSOR_MTLS_UPSTREAM=mtls:9443 \
	-e OPENCTEM_API_UPSTREAM=api:8000 -e OPENCTEM_WEB_UPSTREAM=web:8000 \
	-e OPENCTEM_ADMIN_SITE=port -e OPENCTEM_ADMIN_ALLOWED_CIDRS="$subnet" \
	-v "$cfg:/etc/caddy:ro" --entrypoint sh "$l4image" /etc/caddy/entrypoint.sh >/dev/null
l4ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$run-gwl4")"
for _ in $(seq 1 30); do
	docker run --rm --network "$net" curlimages/curl:latest -sk -m 2 -o /dev/null \
		--resolve "gateway.test:443:$l4ip" https://gateway.test/health >/dev/null 2>&1 && break
	sleep 1
done
# Browsers and token clients are served exactly as by the stock gateway,
# over HTTP/2 and HTTP/1.1.
GW="$run-gwl4"
probe web GET / --http2
probe web GET / --http1.1
probe web GET /login
probe api GET /health --http2
probe api GET /health --http1.1
probe api GET /api/v1/ws --http1.1
probe api POST /api/v3/sensor/openctem.sensor.v3.SensorService/Heartbeat
probe api GET /api/v1/findings -H "Authorization: Bearer oct_example"
probe 404 GET /metrics
unset GW
got="$(docker run --rm --network "$net" curlimages/curl:latest -sk -m 5 -o /dev/null -w '%{http_version}' \
	--resolve "gateway.test:443:$l4ip" --http2 https://gateway.test/ 2>/dev/null || true)"
if [ "$got" = 2 ]; then ok "[l4] browser request negotiated HTTP/2"; else bad "[l4] HTTP version '$got', want 2"; fi

# hello <label> <openssl s_client args...>: a raw TLS ClientHello to the l4 gateway
# (HELLO_PORT, default the main HTTPS port).
hello() {
	local label="$1"
	shift
	docker run --rm --network "$net" --entrypoint sh "$image" -c \
		"apk add -q --no-cache openssl >/dev/null 2>&1; echo | timeout 4 openssl s_client -connect $l4ip:${HELLO_PORT:-443} $* 2>&1" | tr -d '\000' || true
}
captured() { docker exec "$run-mtls" sh -c 'cat /tmp/conn.* 2>/dev/null' | tr -c '[:print:]' '.' || true; }
passed_through() { captured | { grep -o 'QUIT' || true; } | wc -l; }
seen_before="$(passed_through)"
hello alpn -alpn openctem-sensor/3,h2 >/dev/null
sleep 1
after="$(captured)"
if [ "$({ grep -o 'QUIT' || true; } <<<"$after" | wc -l)" -gt "$seen_before" ] && grep -q 'openctem-sensor/3' <<<"$after"; then
	ok "[l4] ClientHello offering the sensor ALPN id (no SNI) passed through with PROXY v2"
else
	bad "[l4] sensor ALPN id was not passed through to the mTLS listener"
fi
seen_before="$(passed_through)"
hello sni -servername sensors.gateway.test >/dev/null
sleep 1
if [ "$(passed_through)" -gt "$seen_before" ]; then
	ok "[l4] ClientHello for the dedicated sensor host (SNI) passed through"
else
	bad "[l4] dedicated sensor host was not passed through"
fi
seen_before="$(passed_through)"
out="$(hello web -servername gateway.test -alpn h2,http/1.1)"
sleep 1
if [ "$(passed_through)" -eq "$seen_before" ] && grep -q 'ALPN protocol: h2' <<<"$out"; then
	ok "[l4] ClientHello without the sensor id is terminated by the gateway (h2)"
else
	bad "[l4] a browser ClientHello reached the mTLS listener or did not negotiate h2"
fi

# The sensor ALPN routing belongs to the main HTTPS listener only. On the
# console's site a sensor hello must be terminated by the gateway like any
# other (and so meet that site's client-network gate), never passed to the API.
for _ in $(seq 1 30); do
	HELLO_PORT=8443 hello wait -servername gateway.test -alpn h2 | grep -q 'ALPN protocol: h2' && break
	sleep 1
done
seen_before="$(passed_through)"
out="$(HELLO_PORT=8443 hello console -alpn openctem-sensor/3,h2)"
sleep 1
if [ "$(passed_through)" -eq "$seen_before" ] && grep -q 'ALPN protocol: h2' <<<"$out"; then
	ok "[l4] sensor ALPN hello on the console's port is terminated by the gateway, not passed to the API"
else
	bad "[l4] sensor ALPN hello on the console's port was passed through or the port did not answer"
fi

if [ "$fail" -ne 0 ]; then
	echo "gateway smoke test FAILED"
	docker logs "$run-gw" 2>&1 | tail -20
	exit 1
fi
echo "gateway smoke test passed"
