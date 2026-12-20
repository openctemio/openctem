#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# Tests for feed-components.sh with stub gh and docker on PATH.
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=testlib.sh
source "$HERE/testlib.sh"
FC="$RELEASE_DIR/feed-components.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"

# gh stub: `release list -R <repo> ...` prints $tmp/releases/<repo name>.json.
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
repo=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-R" ]]; then repo="$2"; shift; fi
  shift
done
f="$STUB_DIR/releases/${repo#openctemio/}.json"
[[ -f "$f" ]] || { echo "no such repo $repo" >&2; exit 1; }
cat "$f"
STUB
# docker stub: `buildx imagetools inspect <image:tag> ...` prints a manifest
# when $tmp/images/<image:tag with / and : as _> holds a digest.
cat >"$tmp/bin/docker" <<'STUB'
#!/usr/bin/env bash
ref="$4"
f="$STUB_DIR/images/$(tr '/:' '__' <<<"$ref")"
[[ -f "$f" ]] || { echo "not found: $ref" >&2; exit 1; }
printf '{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"%s","size":1}\n' "$(cat "$f")"
STUB
# cosign stub: logs its arguments; fails when the image reference is listed in
# $tmp/unsigned (one "<image>@<digest>" per line) or when the certificate
# identity is not the one the test expects ($tmp/identity-want, if present).
cat >"$tmp/bin/cosign" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$STUB_DIR/cosign.log"
ref="$2"
if [[ -f "$STUB_DIR/unsigned" ]] && grep -qxF "$ref" "$STUB_DIR/unsigned"; then
  echo "Error: no matching signatures" >&2
  exit 1
fi
exit 0
STUB
chmod +x "$tmp/bin/gh" "$tmp/bin/docker" "$tmp/bin/cosign"
printf 'sensor:\n  product: openctemio-sensor\n  latest: v0.23.9\n  image: ghcr.io/openctemio/sensor\n  release_identity: https://github.com/openctemio/sensor/.github/workflows/docker-publish.yml\n' >"$tmp/versions.yaml"
export FEED_VERSIONS_FILE="$tmp/versions.yaml"
mkdir -p "$tmp/releases" "$tmp/images"
export STUB_DIR="$tmp" PATH="$tmp/bin:$PATH" GH_RETRY_ATTEMPTS=1

d1="sha256:$(printf 'a%.0s' {1..64})"
d2="sha256:$(printf 'b%.0s' {1..64})"
cat >"$tmp/releases/sensor.json" <<'EOF'
[{"tagName":"v0.23.10","publishedAt":"2026-10-17T10:00:00Z"},
 {"tagName":"v0.23.9","publishedAt":"2026-10-16T10:00:00Z"},
 {"tagName":"sensor/v9.9.9","publishedAt":"2026-10-18T10:00:00Z"},
 {"tagName":"v0.23.2","publishedAt":"2026-10-15T10:00:00Z"}]
EOF
cat >"$tmp/releases/sdk-go.json" <<'EOF'
[{"tagName":"v0.34.0","publishedAt":"2026-10-15T17:44:37Z"},{"tagName":"v0.33.0","publishedAt":"2026-10-14T19:12:46Z"}]
EOF
# v0.23.10 has no image yet: v0.23.9 is chosen (semver order, not text order).
echo "$d1" >"$tmp/images/ghcr.io_openctemio_sensor_v0.23.9"
echo "$d2" >"$tmp/images/ghcr.io_openctemio_sensor_v0.23.2"

echo '[{"tagName":"v0.4.0","publishedAt":"2026-11-05T01:37:33Z"},{"tagName":"v0.3.1","publishedAt":"2026-10-15T03:40:05Z"}]' >"$tmp/releases/ci.json"
echo "$d2" >"$tmp/images/ghcr.io_openctemio_ci_v0.4.0"

list="sensor openctemio/sensor ghcr.io/openctemio/sensor
sdk openctemio/sdk-go -
ci openctemio/ci ghcr.io/openctemio/ci"
out="$(printf '%s\n' "$list" | bash "$FC" 2>/dev/null)"; rc=$?
assert_eq "resolves: exit 0" 0 "$rc"
assert_eq "sensor: newest release with a published image" "v0.23.9" "$(jq -r '.[] | select(.component=="sensor") | .version' <<<"$out")"
assert_eq "sensor: its digest" "$d1" "$(jq -r '.[] | select(.component=="sensor") | .digest' <<<"$out")"
assert_eq "sensor: notes link" "https://github.com/openctemio/sensor/releases/tag/v0.23.9" "$(jq -r '.[] | select(.component=="sensor") | .notes_url' <<<"$out")"
assert_eq "sensor: published_at" "2026-10-16T10:00:00Z" "$(jq -r '.[] | select(.component=="sensor") | .published_at' <<<"$out")"
assert_eq "sdk: newest release" "v0.34.0" "$(jq -r '.[] | select(.component=="sdk") | .version' <<<"$out")"
assert_eq "ci: newest release with a published image" "v0.4.0" "$(jq -r '.[] | select(.component=="ci") | .version' <<<"$out")"
assert_eq "ci: its digest" "$d2" "$(jq -r '.[] | select(.component=="ci") | .digest' <<<"$out")"
assert_eq "sdk: no digest key" "false" "$(jq -r '.[] | select(.component=="sdk") | has("digest")' <<<"$out")"

# Every recorded digest was verified against its component's own release
# workflow at the release tag (sensor: from versions.yaml; ci: pinned).
log="$(cat "$tmp/cosign.log")"
assert_contains "verify: sensor image by digest" "verify ghcr.io/openctemio/sensor@$d1" "$log"
assert_contains "verify: sensor identity at its tag" "--certificate-identity https://github.com/openctemio/sensor/.github/workflows/docker-publish.yml@refs/tags/v0.23.9" "$log"
assert_contains "verify: ci identity at its tag" "--certificate-identity https://github.com/openctemio/ci/.github/workflows/images.yml@refs/tags/v0.4.0" "$log"
assert_contains "verify: issuer" "--certificate-oidc-issuer https://token.actions.githubusercontent.com" "$log"

# An unverified digest is refused: the run fails (exit 3) and records nothing.
echo "ghcr.io/openctemio/sensor@$d1" >"$tmp/unsigned"
out="$(printf '%s\n' "$list" | bash "$FC" 2>"$tmp/err")"; rc=$?
assert_eq "unverified: exit 3" 3 "$rc"
assert_eq "unverified: nothing recorded" "" "$out"
assert_contains "unverified: says which image" "signature check FAILED for ghcr.io/openctemio/sensor@$d1" "$(cat "$tmp/err")"
find "$tmp/unsigned" -delete

# A component with no signing identity is refused, not recorded unchecked.
echo '[{"tagName":"v1.0.0","publishedAt":"2026-11-05T00:00:00Z"}]' >"$tmp/releases/connector-y.json"
echo "$d1" >"$tmp/images/ghcr.io_openctemio_connector-y_v1.0.0"
out="$(printf 'connector-y openctemio/connector-y ghcr.io/openctemio/connector-y\n' | bash "$FC" 2>&1)"; rc=$?
assert_eq "no identity: exit 3" 3 "$rc"
assert_contains "no identity: says so" "no signing identity for component connector-y" "$out"

# Only the newest FEED_CANDIDATES releases are tried.
out="$(printf '%s\n' "$list" | FEED_CANDIDATES=1 bash "$FC" 2>&1)"; rc=$?
assert_eq "no image within the candidates: exit 1" 1 "$rc"
assert_contains "no image within the candidates: says which" "no usable release of openctemio/sensor" "$out"

# A repository that cannot be read fails the run (never a feed without it).
out="$(printf 'connector-x openctemio/connector-x ghcr.io/openctemio/connector-x\n' | bash "$FC" 2>&1)"; rc=$?
assert_eq "unreadable repository: fails" 1 "$rc"

# Malformed lines and foreign repositories are refused.
for line in "Sensor openctemio/sensor -" "sensor someone/sensor -" "sensor openctemio/sensor" "sensor openctemio/sensor - extra"; do
  out="$(printf '%s\n' "$line" | bash "$FC" 2>&1)"; rc=$?
  assert_eq "refused line: $line" 1 "$rc"
done

# An empty list is an error.
out="$(printf '' | bash "$FC" 2>&1)"; rc=$?
assert_eq "empty list: fails" 1 "$rc"

finish
