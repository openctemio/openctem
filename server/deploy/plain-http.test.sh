#!/usr/bin/env bash
# The plain-HTTP overlay keeps the platform console reachable: it replaces the
# gateway's ports, so the console port must be listed again, published exactly
# as the base file publishes it (loopback unless OPENCTEM_ADMIN_BIND says
# otherwise). Renders `docker compose config` only; nothing is started.
# Run: bash server/deploy/plain-http.test.sh
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if ! docker compose version > /dev/null 2>&1; then
	echo "skip: docker compose is not available"
	exit 0
fi
tmp="$(mktemp -d)"
trap 'find "$tmp" -delete' EXIT
failed=0
check() { # check <name> <command...>
	local n="$1"
	shift
	if "$@"; then echo "ok:   $n"; else echo "FAIL: $n"; failed=1; fi
}
envf="$tmp/env"
{
	echo "OPENCTEM_VERSION=v0.0.0"
	echo "OPENCTEM_HOSTNAME=localhost"
	echo "OPENCTEM_TLS_MODE=http"
	echo "OPENCTEM_ALLOW_PLAIN_HTTP=true"
	# Every other required variable gets a placeholder.
	grep -oE '\$\{[A-Z_0-9]+:\?' "$here/docker-compose.yml" | tr -d '${:?' | sort -u |
		grep -vxE 'OPENCTEM_VERSION|OPENCTEM_HOSTNAME' | sed 's/$/=placeholder/'
} > "$envf"

# ports <bind-env...>: "host_ip:published->target" lines of the gateway.
ports() {
	env "$@" docker compose --env-file "$envf" -f "$here/docker-compose.yml" -f "$here/docker-compose.plain-http.yml" config --format json 2> "$tmp/err" |
		python3 -I -c '
import json, sys
for p in json.load(sys.stdin)["services"]["gateway"]["ports"]:
    print("%s:%s->%s" % (p.get("host_ip", ""), p["published"], p["target"]))'
}
base_ports() {
	docker compose --env-file "$envf" -f "$here/docker-compose.yml" config --format json 2> /dev/null |
		python3 -I -c '
import json, sys
for p in json.load(sys.stdin)["services"]["gateway"]["ports"]:
    print("%s:%s->%s" % (p.get("host_ip", ""), p["published"], p["target"]))'
}

out="$(ports)"
check "plain HTTP port is published on loopback" grep -qx '127.0.0.1:8081->80' <<< "$out"
check "console port is still published" grep -qx '127.0.0.1:8443->8443' <<< "$out"
check "console is not published wider than the base file" bash -c "
	b=\$(cat <<< '$(base_ports)' | grep -- '->8443'); o=\$(cat <<< '$out' | grep -- '->8443'); [ -n \"\$b\" ] && [ \"\$b\" = \"\$o\" ]"
out="$(ports OPENCTEM_ADMIN_BIND=10.1.2.3 OPENCTEM_ADMIN_PORT=9443)"
check "console bind and port follow the settings" grep -qx '10.1.2.3:9443->9443' <<< "$out"
check "only two ports are published" test "$(wc -l <<< "$out")" -eq 2
exit "$failed"
