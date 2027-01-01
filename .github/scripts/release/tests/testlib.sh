#!/usr/bin/env bash
# testlib.sh: tiny assertion helpers for the release script tests.
# Source it from a test_*.sh, call the assert_* helpers, end with `finish`.
set -uo pipefail

TESTS_RUN=0
TESTS_FAILED=0
export RELEASE_DIR
RELEASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

assert_eq() { # name want got
  TESTS_RUN=$((TESTS_RUN + 1))
  if [[ "$2" != "$3" ]]; then
    TESTS_FAILED=$((TESTS_FAILED + 1))
    printf '  FAIL %s\n    want: %q\n    got:  %q\n' "$1" "$2" "$3"
  fi
}

assert_contains() { # name needle haystack
  TESTS_RUN=$((TESTS_RUN + 1))
  if [[ "$3" != *"$2"* ]]; then
    TESTS_FAILED=$((TESTS_FAILED + 1))
    printf '  FAIL %s\n    want to contain: %q\n    got: %s\n' "$1" "$2" "$3"
  fi
}

assert_not_contains() { # name needle haystack
  TESTS_RUN=$((TESTS_RUN + 1))
  if [[ "$3" == *"$2"* ]]; then
    TESTS_FAILED=$((TESTS_FAILED + 1))
    printf '  FAIL %s\n    must not contain: %q\n    got: %s\n' "$1" "$2" "$3"
  fi
}

assert_rc() { # name want-rc command...
  local name="$1" want="$2" got
  shift 2
  "$@" >/dev/null 2>&1
  got=$?
  assert_eq "$name (exit code)" "$want" "$got"
}

# new_repo DIR: an empty git repository with a deterministic identity.
new_repo() {
  git init -q -b main "$1"
  git -C "$1" config user.name test
  git -C "$1" config user.email test@example.invalid
  git -C "$1" config commit.gpgsign false
  git -C "$1" config tag.gpgsign false
}

# commit DIR MESSAGE [FILE]: commit a change (touches FILE, default "f").
commit() {
  local f="${3:-f}"
  mkdir -p "$(dirname "$1/$f")"
  echo "$2 $RANDOM" >>"$1/$f"
  git -C "$1" add -A
  git -C "$1" commit -q -m "$2"
}

finish() {
  echo "  $TESTS_RUN assertion(s), $TESTS_FAILED failed"
  [[ $TESTS_FAILED -eq 0 ]]
}

# scenario DIR: a bare "origin" and a clone "work" shaped like this repository:
#   main     v0.1.0 (with versions.yaml and its consumers), then a SQUASHED
#            release of develop (single parent) plus server/deploy/VERSION, v0.2.0
#   develop  branched at v0.1.0; after the release it gains a fix, a feature
#            and deletes gone.txt (which main still has)
# Prints nothing; sets nothing. The clone is "$DIR/work", origin "$DIR/origin.git".
scenario() {
  local d="$1" w="$1/work"
  git init -q --bare -b main "$d/origin.git"
  new_repo "$w"
  git -C "$w" remote add origin "$d/origin.git"
  version_fixture "$w"
  commit "$w" "chore: init" a.txt
  git -C "$w" tag -a v0.1.0 -m v0.1.0
  git -C "$w" switch -q -c develop
  commit "$w" "feat(api): first feature" b.txt
  commit "$w" "fix(web): first fix" c.txt
  commit "$w" "chore: add gone" gone.txt
  # Squash-release develop into main: main gets develop's tree, one parent.
  git -C "$w" switch -q main
  git -C "$w" checkout -q develop -- .
  printf 'v0.2.0\n' >"$w/server/deploy/VERSION"
  git -C "$w" add server/deploy/VERSION
  git -C "$w" commit -q -m "Release v0.2.0 (#1)"
  git -C "$w" tag -a v0.2.0 -m v0.2.0
  git -C "$w" switch -q develop
  commit "$w" "fix(api): after release" d.txt
  git -C "$w" rm -q gone.txt
  git -C "$w" commit -q -m "chore: remove gone"
  git -C "$w" push -q origin main develop --tags
}

# version_fixture DIR: versions.yaml plus every consumer (the API's embedded
# copy included), all in agreement. No Go file holds a version.
version_fixture() {
  local d="$1"
  mkdir -p "$d/server/deploy" "$d/server/internal/versions" "$d/web/src/features/ci-runners/lib"
  cat >"$d/versions.yaml" <<'YAML'
# A manifest.
sensor:
  product: openctemio-sensor
  latest: v0.6.4
  min: ""
  image: ghcr.io/openctemio/sensor
  install: sensor
  release_identity: https://github.com/openctemio/sensor/.github/workflows/docker-publish.yml
  digest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
connector-tenable:
  product: openctemio-connector-tenable
  latest: v0.1.0
  min: ""
  image: ghcr.io/openctemio/connector-tenable
  install: connector-tenable
  release_identity: https://github.com/openctemio/connector-tenable/.github/workflows/images.yml
  digest: sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
sdk:
  latest: v0.14.0
  min: ""
  advisories: ""
ci:
  latest: v0.2.0
  min: ""
YAML
  cp "$d/versions.yaml" "$d/server/internal/versions/versions.yaml"
  printf 'OPENCTEM_VERSION=\nOTHER=1\n' >"$d/server/deploy/.env.example"
  cat >"$d/server/deploy/docker-compose.yml" <<'YAML'
    image: x:${UI_VERSION:-${OPENCTEM_VERSION:?run setup.sh}}
YAML
  cat >"$d/server/deploy/docker-compose.job-signer.yml" <<'YAML'
    image: x:${API_VERSION:-${OPENCTEM_VERSION:?run setup.sh}}
YAML
  cat >"$d/server/deploy/docker-compose.sensor.yml" <<'YAML'
    image: x:${API_VERSION:-${OPENCTEM_VERSION:?run setup.sh}}
    image: ${SENSOR_IMAGE:-ghcr.io/openctemio/sensor}:${SENSOR_VERSION:-v0.6.4}
YAML
  cat >"$d/server/deploy/docker-compose.tenable-connector.yml" <<'YAML'
services:
  tenable-connector:
    image: ${TENABLE_CONNECTOR_IMAGE:-ghcr.io/openctemio/connector-tenable}:${TENABLE_CONNECTOR_VERSION:-v0.1.0}
YAML
  cat >"$d/server/deploy/docker-compose.relay-sensor.yml" <<'YAML'
    image: ${SENSOR_IMAGE:-ghcr.io/openctemio/sensor}:${SENSOR_VERSION:-v0.6.4}-relay
YAML
  cat >"$d/server/deploy/openctem" <<'SH'
	ver="${ver:-v0.6.4}"
SH
  echo "export const CI_RELEASE_FALLBACK = 'v0.2.0'" >"$d/web/src/features/ci-runners/lib/ci.ts"
  printf '{\n  "name": "w",\n  "version": "0.0.0",\n  "private": true\n}\n' >"$d/web/package.json"
}

# stub_release_lists DIR: gh and docker stubs on PATH for refresh-latest.sh, so
# a cut never reads the real release lists. `gh release list -R <repo>` prints
# DIR/releases/<repo name>.json ("[]" when absent: no release); `docker buildx
# imagetools inspect <image:tag>` answers with the digest in
# DIR/images/<image:tag with / and : as _>. Any other gh command fails. A
# cosign stub verifies everything unless DIR/cosign-fail exists.
stub_release_lists() {
  local d="$1"
  mkdir -p "$d/bin" "$d/releases" "$d/images"
  cat >"$d/bin/gh" <<'STUB'
#!/usr/bin/env bash
[[ "${1:-}" == release && "${2:-}" == list ]] || exit 1
repo=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-R" ]]; then repo="$2"; shift; fi
  shift
done
f="$STUB_DIR/releases/${repo#openctemio/}.json"
if [[ -f "$f" ]]; then cat "$f"; else echo '[]'; fi
STUB
  cat >"$d/bin/docker" <<'STUB'
#!/usr/bin/env bash
f="$STUB_DIR/images/$(tr '/:' '__' <<<"${4:-}")"
[[ -f "$f" ]] || exit 1
printf '{"digest":"%s"}\n' "$(cat "$f")"
STUB
  # cosign: verifies every image unless DIR/cosign-fail exists; every
  # call is appended to DIR/cosign.log.
  cat >"$d/bin/cosign" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$STUB_DIR/cosign.log"
[[ -f "$STUB_DIR/cosign-fail" ]] && { echo "Error: no matching signatures" >&2; exit 1; }
exit 0
STUB
  chmod +x "$d/bin/gh" "$d/bin/docker" "$d/bin/cosign"
  export STUB_DIR="$d" PATH="$d/bin:$PATH" GH_RETRY_ATTEMPTS=1
}
