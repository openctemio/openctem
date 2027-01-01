#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
# sync-versions.sh: copy versions.yaml into every default that repeats it
# (server/docs/rfcs/RFC-037).
#
# The API reads every version default from a byte-for-byte copy of
# versions.yaml embedded at build time (server/internal/versions/versions.yaml):
# go:embed cannot reach outside the Go module in server/. This script writes that
# copy; no Go file holds a version, so a bump changes YAML (and the few
# non-Go consumers below) only. A sensor or SDK release needs no bump at all:
# running instances learn it from the signed release feed (RFC-037 §12).
#
#   sync-versions.sh            rewrite the consumers in place
#   sync-versions.sh --check    change nothing; list each drifted default and
#                               exit 1 (the "Version consistency" CI job)
#   sync-versions.sh --root DIR operate on another checkout (tests)
#   sync-versions.sh --release vX.Y.Z
#                               the checkout is the release branch of vX.Y.Z
#                               (or main right after it merged): server/deploy/VERSION
#                               must be exactly vX.Y.Z, which may be newer than
#                               the newest tag because the tag comes after
#
# THE CONSUMER TABLE BELOW IS THE ONLY PLACE a versioned default is allowed to
# live outside versions.yaml. Adding a default somewhere else? Add a row (a
# Go default reads internal/versions instead).
#
# It also checks the invariants that have no value to copy:
#   - versions.yaml values are versions (vX.Y.Z) or "" where "" is allowed,
#     and every sensor product section (any section other than platform,
#     sdk and ci) has its keys (the API's tests check the rest);
#   - a first-party product (image under ghcr.io/openctemio/) names the
#     manifest digest of its latest image (digest: sha256:<64 hex>), so the
#     install snippets pin image:tag@digest;
#   - server/deploy/VERSION (the tag checkout's install version, written only on
#     a release branch) is not newer than the newest tag (when tags are
#     present), except on the release branch that is about to create that tag
#     (--release), where it must name exactly that version;
#   - versions.yaml has no platform or chart section: the platform version is
#     the git tag, never a committed value on develop;
#   - web/package.json carries the placeholder version 0.0.0, never a release.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$HERE/lib.sh"

ROOT="$(cd "$HERE/../../.." && pwd)"
CHECK=0
RELEASE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK=1 ;;
    --root) ROOT="$(cd "$2" && pwd)"; shift ;;
    --release) RELEASE="$2"; shift ;;
    -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); if ($0 !~ /^shellcheck/) print; next } NR > 1 { exit }' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

[[ -z "$RELEASE" ]] || rel_is_version "$RELEASE" || { echo "--release must be vX.Y.Z, got '$RELEASE'" >&2; exit 2; }
MANIFEST="$ROOT/versions.yaml"
[[ -f "$MANIFEST" ]] || { echo "no versions.yaml at $ROOT" >&2; exit 2; }

# The API's embedded copy of versions.yaml (whole file, byte for byte).
EMBEDDED="server/internal/versions/versions.yaml"

# key | file (relative to the root) | closer | sed -E regex. Group 1 is the
# text before the value, group 2 the value; the regex ends right after the
# value's closing delimiter (closer: '"', '}' or nothing), which is put back.
# Never a Go file: Go reads the embedded copy.
CONSUMERS=(
  'sensor.latest|server/deploy/docker-compose.sensor.yml|}|(SENSOR_VERSION:-)([^}]*)\}'
  'sensor.latest|server/deploy/docker-compose.relay-sensor.yml|}|(SENSOR_VERSION:-)([^}]*)\}'
  'sensor.latest|server/deploy/openctem|}|(ver="\$\{ver:-)([^}]*)\}'
  'connector-tenable.latest|server/deploy/docker-compose.tenable-connector.yml|}|(TENABLE_CONNECTOR_VERSION:-)([^}]*)\}'
  'ci.latest|web/src/features/ci-runners/lib/ci.ts|'"'"'|^(export const CI_RELEASE_FALLBACK = '"'"')([^'"'"']*)'"'"''
)

# The sections that are not sensor products.
FIXED_SECTIONS=" sdk ci "

problems=0
problem() { echo "::error::$*"; problems=$((problems + 1)); }

# Every top-level section that is not a fixed one is a sensor product.
mapfile -t PRODUCTS < <(awk '/^[^[:space:]#][^:]*:[[:space:]]*(#.*)?$/ { s = $0; sub(/:.*/, "", s); print s }' "$MANIFEST" |
  while read -r s; do [[ "$FIXED_SECTIONS" == *" $s "* ]] || echo "$s"; done)
[[ " ${PRODUCTS[*]} " == *" sensor "* ]] || problem "versions.yaml: the scanning sensor section (sensor:) is missing"

# key | kind: version, version? (may be ""), versions (space-separated, may be
# ""), text (set), text? (may be "").
CHECKS=(sdk.latest:version sdk.min:version? sdk.advisories:versions ci.latest:version ci.min:version?)
for prod in "${PRODUCTS[@]}"; do
  CHECKS+=("$prod.product:text" "$prod.latest:version" "$prod.min:version?" "$prod.image:text" "$prod.install:text" "$prod.release_identity:text")
done

declare -A VALUE
for check in "${CHECKS[@]}"; do
  key="${check%:*}" kind="${check##*:}"
  if ! v="$(rel_yaml_get "$MANIFEST" "$key")"; then
    problem "versions.yaml: $key is missing"
    continue
  fi
  VALUE[$key]="$v"
  case "$kind" in
    text) [[ -n "$v" ]] || problem "versions.yaml: $key must be set" ;;
    versions)
      for a in $v; do rel_is_version "$a" || problem "versions.yaml: $key '$a' is not vX.Y.Z"; done ;;
    version | version?)
      if [[ -z "$v" ]]; then
        [[ "$kind" == "version?" ]] || problem "versions.yaml: $key must be set"
      elif ! rel_is_version "$v"; then
        problem "versions.yaml: $key '$v' is not vX.Y.Z"
      fi ;;
  esac
done

# A first-party image is pinned by digest in the install snippets: refresh-latest.sh
# writes the digest with "latest"; a hand edit of one without the other, or a
# new product without a digest, fails here.
for prod in "${PRODUCTS[@]}"; do
  image="$(rel_yaml_get "$MANIFEST" "$prod.image" 2>/dev/null || true)"
  [[ "$image" == ghcr.io/openctemio/* ]] || continue
  d="$(rel_yaml_get "$MANIFEST" "$prod.digest" 2>/dev/null || true)"
  if [[ -z "$d" ]]; then
    problem "versions.yaml: $prod.digest is missing: the install snippets pin the image by digest (refresh-latest.sh writes it)"
  elif [[ ! "$d" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    problem "versions.yaml: $prod.digest '$d' is not sha256:<64 hex>"
  fi
done

# The platform version is the git tag. The only committed copy is
# server/deploy/VERSION, which a tag's checkout installs by default; cut-release.sh
# writes it on the release branch and it never reaches develop. Only a release
# branch (--release) may name the version it is about to tag, and it must name
# exactly that.
for section in platform chart; do
  if grep -qE "^${section}:" "$MANIFEST"; then
    problem "versions.yaml: the '$section' section is gone: the platform version is the git tag (server/deploy/VERSION on a release branch), the chart version lives in openctemio/helm-charts"
  fi
done
latest_tag="$(rel_latest_tag "$ROOT" 2>/dev/null || true)"
version_file="$ROOT/$VERSION_FILE"
have_version=""
[[ ! -f "$version_file" ]] || have_version="$(tr -d '[:space:]' <"$version_file")"
if [[ -n "$RELEASE" ]]; then
  [[ "$have_version" == "$RELEASE" ]] ||
    problem "$VERSION_FILE is '${have_version:-missing}', but this is the release branch of $RELEASE: its checkout must install $RELEASE (cut-release.sh writes it)"
elif [[ -n "$have_version" ]]; then
  rel_is_version "$have_version" || problem "$VERSION_FILE: '$have_version' is not vX.Y.Z"
  if [[ -n "$latest_tag" ]] && rel_version_gt "$have_version" "$latest_tag"; then
    problem "$VERSION_FILE: $have_version is newer than the newest tag $latest_tag (only release/$have_version may say that, checked with --release)"
  fi
fi

pkg="$ROOT/web/package.json"
if [[ -f "$pkg" ]]; then
  pkg_version="$(sed -nE 's/^  "version": "([^"]*)",?$/\1/p' "$pkg" | head -n 1)"
  if [[ "$pkg_version" != "0.0.0" ]]; then
    problem "web/package.json: version is '$pkg_version'; it must stay 0.0.0. The web version comes from the release tag (NEXT_PUBLIC_APP_VERSION) or git, never from package.json"
  fi
fi

for row in "${CONSUMERS[@]}"; do
  IFS='|' read -r key rel closer regex <<<"$row"
  file="$ROOT/$rel"
  [[ -n "${VALUE[$key]+x}" ]] || continue
  if [[ ! -f "$file" ]]; then
    problem "$rel: missing (consumer of $key)"
    continue
  fi
  if ! grep -qE "$regex" "$file"; then
    problem "$rel: no default for $key matches /$regex/ (the line moved or changed shape: update the row in sync-versions.sh)"
    continue
  fi
  want="${VALUE[$key]}"
  # The value goes between group 1 and the closer; "|" is the sed delimiter
  # (no regex or value here contains one).
  tmp="$(mktemp)"
  sed -E "s|${regex}|\\1${want}${closer}|" "$file" >"$tmp"
  if ! cmp -s "$file" "$tmp"; then
    if [[ $CHECK -eq 1 ]]; then
      have="$(grep -E "$regex" "$file" | head -n 1 | sed -E "s|.*${regex}.*|\\2|")"
      problem "$rel: $key default is '${have}', versions.yaml says '${want}'"
    else
      cat "$tmp" >"$file"
      echo "updated $rel ($key = ${want:-\"\"})"
    fi
  fi
  rm -f "$tmp"
done

# Every compose file: a product's image with a fixed default version
# (image:${VAR:-vX.Y.Z} or image:vX.Y.Z) names that product's "latest", also in a
# file that is not in the consumer table above (then the row is missing).
# Read after the consumers were written, so a file in the table is in sync.
for file in "$ROOT"/server/deploy/docker-compose*.yml; do
  [[ -f "$file" ]] || continue
  for prod in "${PRODUCTS[@]}"; do
    image="$(rel_yaml_get "$MANIFEST" "$prod.image" 2>/dev/null || true)"
    want="${VALUE[$prod.latest]:-}"
    [[ -n "$image" && -n "$want" ]] || continue
    while IFS= read -r have; do
      [[ -z "$have" || "$have" == "$want" ]] ||
        problem "server/deploy/$(basename "$file"): $image default is '$have', versions.yaml says $prod.latest is '$want' (a fixed default needs a row in the consumer table of sync-versions.sh)"
    done < <(grep -E '^[[:space:]]*image:' "$file" | grep -F "$image" |
      sed -nE "s|.*${image//./\\.}\\}?:(\\$\\{[A-Z_]+:-)?(v[0-9]+\\.[0-9]+\\.[0-9]+).*|\\2|p")
  done
done

# The API's embedded copy is the manifest, byte for byte.
embedded="$ROOT/$EMBEDDED"
if ! cmp -s "$MANIFEST" "$embedded"; then
  if [[ $CHECK -eq 1 ]]; then
    problem "$EMBEDDED: differs from versions.yaml (the API embeds this copy)"
  else
    mkdir -p "$(dirname "$embedded")"
    cat "$MANIFEST" >"$embedded"
    echo "updated $EMBEDDED"
  fi
fi

if [[ $problems -gt 0 ]]; then
  echo
  echo "$problems problem(s). Fix versions.yaml, then run .github/scripts/release/sync-versions.sh"
  exit 1
fi
[[ $CHECK -eq 1 ]] && echo "versions.yaml, its embedded copy and its ${#CONSUMERS[@]} consumers agree"
exit 0
