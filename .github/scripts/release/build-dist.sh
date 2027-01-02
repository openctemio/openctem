#!/usr/bin/env bash
# build-dist.sh <component>...
#
# Builds the release archives for installs without containers
# (server/docs/deployment/binary-install.md) and for private registries
# (server/docs/deployment/air-gapped.md). The Release workflow and its pull
# request dry run call this script, so what a pull request tests is what a tag
# publishes. Run it from any directory; it works on a checkout of this
# repository.
#
# Components:
#   server           openctem-server-<v>-linux-<arch>.tar.gz: the API server
#                    (with its operator commands as links), the job signer,
#                    openctem-migrate with the migration files, the OpenAPI spec,
#                    the sensor config templates, systemd units, env examples
#   bootstrap-admin  bootstrap-admin-<v>-<os>-<arch>.tar.gz (.zip on windows):
#                    the first-administrator CLI as a standalone binary
#   gateway          openctem-gateway-<v>-linux-<arch>.tar.gz: Caddy with the
#                    layer4 module and the gateway configuration
#   web              openctem-web-<v>-linux-<arch>.tar.gz: the web console
#                    (Next.js standalone; needs Node.js, see web/.nvmrc)
#   console          openctem-console-<v>-linux-<arch>.tar.gz: the platform console
#   image-kit        openctem-image-kit-<v>.tar.gz: deploy/airgap (Dockerfiles
#                    that build the images from these archives, the mirror
#                    script, CI and configuration templates)
#   compose          openctem-compose-<v>.tar.gz: server/deploy with VERSION,
#                    the Compose install without a git checkout (install.sh)
#   docs-snippets    docs-snippets-<v>.tar.gz: the commands the public docs
#                    include (server/cmd/render-snippets: every Add sensor
#                    command, the one-command install), the help of
#                    install.sh, setup.sh, bootstrap-admin and the sensor, and
#                    the web console's English strings
#
# Environment:
#   VERSION      release version, e.g. v0.13.0 (default: dev)
#   COMMIT       commit SHA (default: git rev-parse HEAD)
#   TARGET_OS    GOOS (default linux)
#   TARGET_ARCH  GOARCH (default: the host's)
#   OUT_DIR      where archives go (default: <repo>/dist)
#
# Reproducible: Go builds use CGO_ENABLED=0 and -trimpath; the build time and
# every archive's file times are the commit time (SOURCE_DATE_EPOCH); archives
# are sorted, owned by 0:0 and gzipped without a name or time stamp. The
# third-party tools (Caddy, swag) are built at the versions the
# images pin, read from their Dockerfiles, so binaries and images never drift.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
VERSION="${VERSION:-dev}"
COMMIT="${COMMIT:-$(git -C "$ROOT" rev-parse HEAD)}"
TARGET_OS="${TARGET_OS:-linux}"
TARGET_ARCH="${TARGET_ARCH:-$(go env GOARCH 2>/dev/null || uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')}"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct)}"
# Release binaries never take build tags from the environment: GOFLAGS=-tags=...
# (for example the sign-in test seam's authtestseam) would compile test-only code in.
case "${GOFLAGS:-}" in
*-tags*) echo "build-dist: GOFLAGS must not set -tags for a release build (got: $GOFLAGS)" >&2; exit 64 ;;
esac
export SOURCE_DATE_EPOCH GOWORK=off GOFLAGS="${GOFLAGS:-} -mod=readonly"
BUILD_TIME="$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)"

case "$VERSION" in
dev | v[0-9]*) ;;
*) echo "build-dist: VERSION=$VERSION is not vX.Y.Z[-pre] or dev" >&2; exit 64 ;;
esac

die() { echo "build-dist: $*" >&2; exit 1; }

# dockerfile_arg <file> <name>: the default of `ARG <name>=<value>` in a Dockerfile.
dockerfile_arg() {
	local v
	v="$(sed -n "s/^ARG $2=\"\{0,1\}\([^\"]*\)\"\{0,1\}$/\1/p" "$1" | head -n 1)"
	[ -n "$v" ] || die "ARG $2 not found in $1"
	printf '%s' "$v"
}

WORK="$(mktemp -d "${TMPDIR:-/tmp}/openctem-dist.XXXXXX")"
trap 'chmod -R u+w "$WORK" 2>/dev/null; find "$WORK" -mindepth 1 -delete 2>/dev/null; rmdir "$WORK" 2>/dev/null || true' EXIT
mkdir -p "$OUT_DIR"

# pack <staging parent> <dir name> <archive>: a reproducible tar.gz of one directory.
pack() {
	find "$1/$2" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
	tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
		--mode='u+rwX,go+rX,go-w' \
		--format=gnu -C "$1" -cf - "$2" | gzip -n -9 >"$OUT_DIR/$3"
	echo "build-dist: $OUT_DIR/$3"
}

GO_LDFLAGS="-s -w \
 -X github.com/openctemio/openctem/server/pkg/version.Version=${VERSION} \
 -X github.com/openctemio/openctem/server/pkg/version.Commit=${COMMIT} \
 -X github.com/openctemio/openctem/server/pkg/version.BuildTime=${BUILD_TIME}"

gobuild() { # gobuild <out> <pkg>... (in server/)
	local out="$1"; shift
	(cd "$ROOT/server" && CGO_ENABLED=0 GOOS="$TARGET_OS" GOARCH="$TARGET_ARCH" \
		go build -trimpath -ldflags="$GO_LDFLAGS" -o "$out" "$@") || return 1
	# A release binary carries no build tag from the sign-in test suites.
	local f
	for f in "$out"*; do
		[ -f "$f" ] || continue
		bash "$ROOT/.github/scripts/release/check-no-test-seam.sh" "$f" || die "refusing a release binary with the sign-in test seam"
	done
}

common_files() { # common_files <dir>
	cp "$ROOT/LICENSE" "$1/LICENSE"
	sed "s/@VERSION@/${VERSION}/g" "$ROOT/deploy/binary/README.md" >"$1/README.md"
	printf '%s\n' "version: ${VERSION}" "commit: ${COMMIT}" "built: ${BUILD_TIME}" \
		"target: ${TARGET_OS}/${TARGET_ARCH}" >"$1/VERSION"
}

build_server() {
	[ "$TARGET_OS" = linux ] || die "server is built for linux only"
	local name="openctem-server-${VERSION}-linux-${TARGET_ARCH}" d
	d="$WORK/$name"
	mkdir -p "$d/bin" "$d/api/openapi" "$d/systemd" "$d/env"
	gobuild "$WORK/gobin/" ./cmd/server ./cmd/signer ./cmd/openctem-migrate
	install -m 0755 "$WORK/gobin/server" "$d/bin/openctem-server"
	install -m 0755 "$WORK/gobin/signer" "$d/bin/openctem-signer"
	# The operator commands: links to the server binary (server/internal/server/tools.go).
	for t in bootstrap-admin refingerprint repomerge ci-trust-scope-plan asset-canonical receipt-reattribute finding-practice finding-source-backfill compliance-checks provider-addresses recovery-kit sla-correct open-work-recount; do
		ln -s openctem-server "$d/bin/$t"
	done
	# The migration runner (server/cmd/openctem-migrate), as in the migrations image.
	install -m 0755 "$WORK/gobin/openctem-migrate" "$d/bin/openctem-migrate"
	cp -R "$ROOT/server/migrations" "$d/migrations"
	cp -R "$ROOT/server/configs" "$d/configs"
	# The OpenAPI spec the server serves at /openapi.yaml (path relative to its
	# working directory, as in the image).
	if [ ! -s "$ROOT/server/api/openapi/swagger.yaml" ]; then
		make -s -C "$ROOT/server" swagger SWAG_VERSION="$(dockerfile_arg "$ROOT/server/Dockerfile" SWAG_VERSION)" >/dev/null
	fi
	install -m 0644 "$ROOT/server/api/openapi/swagger.yaml" "$d/api/openapi/swagger.yaml"
	# The third-party notices the server serves (About > Open-source licenses),
	# relative to its working directory as in the image. The tool runs here;
	# GOOS/GOARCH tell its `go list` the target platform.
	(cd "$ROOT/server" && CGO_ENABLED=0 go build -o "$WORK/gobin/third-party-notices" ./cmd/third-party-notices)
	(cd "$ROOT/server" && CGO_ENABLED=0 GOOS="$TARGET_OS" GOARCH="$TARGET_ARCH" \
		"$WORK/gobin/third-party-notices" -o "$d/third-party-notices.json")
	install -m 0644 "$ROOT"/deploy/binary/systemd/openctem-server.service \
		"$ROOT"/deploy/binary/systemd/openctem-signer.service \
		"$ROOT"/deploy/binary/systemd/openctem-migrate.service \
		"$ROOT"/deploy/binary/systemd/openctem.sysusers "$d/systemd/"
	install -m 0644 "$ROOT"/deploy/binary/env/server.env.example \
		"$ROOT"/deploy/binary/env/signer.env.example \
		"$ROOT"/deploy/binary/env/migrate.env.example "$d/env/"
	common_files "$d"
	pack "$WORK" "$name" "$name.tar.gz"
}

build_bootstrap_admin() {
	local name="bootstrap-admin-${VERSION}-${TARGET_OS}-${TARGET_ARCH}" bin=bootstrap-admin d
	[ "$TARGET_OS" = windows ] && bin=bootstrap-admin.exe
	d="$WORK/$name"
	mkdir -p "$d"
	gobuild "$d/$bin" ./cmd/bootstrap-admin
	cp "$ROOT/LICENSE" "$d/LICENSE"
	find "$d" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
	if [ "$TARGET_OS" = windows ]; then
		(cd "$d" && TZ=UTC zip -q -X -D "$OUT_DIR/$name.zip" LICENSE "$bin")
		echo "build-dist: $OUT_DIR/$name.zip"
	else
		pack "$WORK" "$name" "$name.tar.gz"
	fi
}

build_gateway() {
	[ "$TARGET_OS" = linux ] || die "gateway is built for linux only"
	local name="openctem-gateway-${VERSION}-linux-${TARGET_ARCH}" d df caddy l4 deps src
	d="$WORK/$name"
	df="$ROOT/server/deploy/gateway/Dockerfile"
	caddy="$(dockerfile_arg "$df" CADDY_VERSION)"
	l4="$(dockerfile_arg "$df" CADDY_L4_VERSION)"
	deps="$(dockerfile_arg "$df" CADDY_DEPS)"
	mkdir -p "$d/bin" "$d/systemd" "$d/env"
	# Same program and pins as the gateway image (server/deploy/gateway/Dockerfile).
	src="$(mktemp -d "$WORK/caddy.XXXX")"
	printf '%s\n' 'package main' 'import (' \
		'	caddycmd "github.com/caddyserver/caddy/v2/cmd"' \
		'	_ "github.com/caddyserver/caddy/v2/modules/standard"' \
		'	_ "github.com/mholt/caddy-l4"' ')' \
		'func main() { caddycmd.Main() }' >"$src/main.go"
	# shellcheck disable=SC2086 # CADDY_DEPS is a list of module@version
	(cd "$src" && go mod init openctem.local/gateway >/dev/null 2>&1 &&
		GOFLAGS=-mod=mod go get "github.com/caddyserver/caddy/v2@${caddy}" "github.com/mholt/caddy-l4@${l4}" $deps >/dev/null 2>&1 &&
		GOFLAGS=-mod=mod go mod tidy >/dev/null 2>&1 &&
		CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_ARCH" GOFLAGS=-mod=mod \
			go build -trimpath -ldflags="-s -w" -o "$d/bin/caddy" .)
	mkdir -p "$d/etc"
	(cd "$ROOT/server/deploy/gateway" && cp -R Caddyfile planes.caddy servers.common entrypoint.sh admin modes sensors "$d/etc/")
	chmod 0755 "$d/etc/entrypoint.sh"
	install -m 0644 "$ROOT/deploy/binary/systemd/openctem-gateway.service" "$ROOT/deploy/binary/systemd/openctem.sysusers" "$d/systemd/"
	install -m 0644 "$ROOT/deploy/binary/env/gateway.env.example" "$d/env/"
	common_files "$d"
	pack "$WORK" "$name" "$name.tar.gz"
}

# web and console: Next.js standalone output plus its static files, laid out
# as in the images (web/Dockerfile). The archive holds native modules (sharp)
# for the build machine's arch and glibc, so each arch is built on its own
# runner and the archive needs a glibc Linux.
web_prepare() {
	[ "$TARGET_OS" = linux ] || die "web/console are built for linux only"
	local want have
	want="$(tr -d 'v \n' <"$ROOT/web/.nvmrc")"
	have="$(node -p 'process.versions.node.split(".")[0]')"
	[ "$have" = "$want" ] || die "Node.js $have on PATH, web/.nvmrc wants $want"
	local host
	host="$(node -p 'process.arch' | sed 's/x64/amd64/')"
	[ "$host" = "$TARGET_ARCH" ] || die "web/console must be built on a $TARGET_ARCH machine (native modules), this one is $host"
	if [ ! -s "$ROOT/web/src/lib/api/generated/api.types.ts" ]; then
		make -s -C "$ROOT/server" contract >/dev/null
		(cd "$ROOT/web" && { [ -d node_modules ] || npm ci --no-audit --no-fund; } && npm run -s generate:api-types)
	fi
	(cd "$ROOT/web" && { [ -d node_modules ] || npm ci --no-audit --no-fund; })
}

web_env() {
	export NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 DOCKER_BUILD=true \
		NEXT_PUBLIC_APP_VERSION="$VERSION" NEXT_PUBLIC_APP_COMMIT="$COMMIT"
}

build_web() {
	web_prepare
	local name="openctem-web-${VERSION}-linux-${TARGET_ARCH}" d
	d="$WORK/$name"
	(web_env && cd "$ROOT/web" && npm run -s build)
	mkdir -p "$d/systemd" "$d/env"
	cp -R "$ROOT/web/.next/standalone" "$d/app"
	cp -R "$ROOT/web/.next/static" "$d/app/.next/static"
	cp -R "$ROOT/web/public" "$d/app/public"
	cp "$ROOT/web/server-with-ws.mjs" "$d/app/server-with-ws.mjs"
	# The web build's third-party notices, next to the server (web/Dockerfile).
	(cd "$ROOT/web" && node scripts/third-party-notices.mjs --out "$d/app/third-party-notices.json")
	mkdir -p "$d/app/.next/cache"
	install -m 0644 "$ROOT/deploy/binary/systemd/openctem-web.service" "$ROOT/deploy/binary/systemd/openctem.sysusers" "$d/systemd/"
	install -m 0644 "$ROOT/deploy/binary/env/web.env.example" "$d/env/"
	tr -d 'v \n' <"$ROOT/web/.nvmrc" >"$d/NODE_VERSION"
	common_files "$d"
	pack "$WORK" "$name" "$name.tar.gz"
}

build_console() {
	web_prepare
	local name="openctem-console-${VERSION}-linux-${TARGET_ARCH}" d
	d="$WORK/$name"
	(web_env && cd "$ROOT/web" && npm run -s build:console)
	mkdir -p "$d/systemd" "$d/env"
	cp -R "$ROOT/web/console/.next/standalone" "$d/app"
	cp -R "$ROOT/web/console/.next/static" "$d/app/console/.next/static"
	# The console build's third-party notices (its server runs in app/console).
	(cd "$ROOT/web" && node scripts/third-party-notices.mjs --out "$d/app/console/third-party-notices.json")
	mkdir -p "$d/app/console/.next/cache"
	install -m 0644 "$ROOT/deploy/binary/systemd/openctem-console.service" "$ROOT/deploy/binary/systemd/openctem.sysusers" "$d/systemd/"
	install -m 0644 "$ROOT/deploy/binary/env/console.env.example" "$d/env/"
	tr -d 'v \n' <"$ROOT/web/.nvmrc" >"$d/NODE_VERSION"
	common_files "$d"
	pack "$WORK" "$name" "$name.tar.gz"
}

build_image_kit() {
	local name="openctem-image-kit-${VERSION}" d
	d="$WORK/$name"
	cp -R "$ROOT/deploy/airgap" "$d"
	# The kit's Dockerfiles default to this release.
	find "$d" -type f -exec sed -i "s/@VERSION@/${VERSION}/g" {} +
	cp "$ROOT/LICENSE" "$d/LICENSE"
	pack "$WORK" "$name" "$name.tar.gz"
}

# The Compose deployment files (server/deploy) with this release's VERSION, so
# install.sh runs without a git checkout. Tracked files only (never a local
# .env or key), without tests, the Kubernetes example and the
# first-day test (e2e/). Covered by
# checksums-sha256.txt and its signature like every archive.
build_compose() {
	local name="openctem-compose-${VERSION}" d f
	d="$WORK/$name"
	mkdir -p "$d"
	while IFS= read -r -d '' f; do
		case "$f" in *_test.go | *.test.sh | kubernetes/* | e2e/*) continue ;; esac
		install -D -m "$([ -x "$ROOT/server/deploy/$f" ] && echo 0755 || echo 0644)" "$ROOT/server/deploy/$f" "$d/$f"
	done < <(git -C "$ROOT/server/deploy" ls-files -z -- .)
	[ "$VERSION" = dev ] || printf '%s\n' "$VERSION" >"$d/VERSION"
	cp "$ROOT/LICENSE" "$d/LICENSE"
	pack "$WORK" "$name" "$name.tar.gz"
}

# The docs snippets of this release (server/docs/development/docs-snippets.md):
# what the public docs include instead of hand-written copies. Text only;
# covered by checksums-sha256.txt and its signature like every archive.
# The sensor's help needs Docker and the network (the image the release's
# versions.yaml names); without them the archive leaves it out and says so.
build_docs_snippets() {
	local name="docs-snippets-${VERSION}" d bin img
	d="$WORK/$name"
	mkdir -p "$d/help"
	bash "$ROOT/server/deploy/install.sh" --help >"$d/help/install.txt"
	bash "$ROOT/server/deploy/setup.sh" --help >"$d/help/setup.txt"
	bin="$WORK/bootstrap-admin-help"
	(cd "$ROOT/server" && CGO_ENABLED=0 GOOS='' GOARCH='' go build -trimpath -o "$bin" ./cmd/bootstrap-admin) ||
		die "bootstrap-admin did not build"
	# The flag package prints the usage and exits 2 on -h.
	"$bin" -h >"$d/help/bootstrap-admin.txt" 2>&1 || true
	grep -q '^Usage of bootstrap-admin' "$d/help/bootstrap-admin.txt" || die "bootstrap-admin -h printed no usage"
	img="$(awk '/^sensor:/{s=1;next} /^[^ #]/{s=0} s&&$1=="image:"{i=$2} s&&$1=="latest:"{l=$2} END{if(i!=""&&l!="")print i":"l}' "$ROOT/versions.yaml")"
	if [ -n "$img" ] && command -v docker >/dev/null 2>&1 &&
		timeout 300 docker pull -q "$img" >/dev/null 2>&1 &&
		timeout 60 docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true --network none \
			"$img" -h >"$d/help/sensor.txt" 2>&1 && grep -q '^Usage:' "$d/help/sensor.txt"; then
		sed -i "1i # openctemio-sensor -h of ${img}" "$d/help/sensor.txt"
	else
		rm -f "$d/help/sensor.txt"
		echo "build-dist: the sensor's help is left out (needs Docker and ${img:-the image in versions.yaml})" >&2
	fi
	(cd "$ROOT/server" && go run ./cmd/render-snippets -out "$d" -version "$VERSION" \
		-templates configs/sensor-products -deploy deploy -ca cmd/render-snippets/example-ca.pem \
		-i18n ../web/src/lib/i18n/dictionaries/en) || die "render-snippets failed"
	cp "$ROOT/LICENSE" "$d/LICENSE"
	pack "$WORK" "$name" "$name.tar.gz"
}

[ $# -gt 0 ] || die "usage: build-dist.sh server|bootstrap-admin|gateway|web|console|image-kit|compose|docs-snippets ..."
for c in "$@"; do
	case "$c" in
	server) build_server ;;
	bootstrap-admin) build_bootstrap_admin ;;
	gateway) build_gateway ;;
	web) build_web ;;
	console) build_console ;;
	image-kit) build_image_kit ;;
	compose) build_compose ;;
	docs-snippets) build_docs_snippets ;;
	*) die "unknown component $c" ;;
	esac
done
