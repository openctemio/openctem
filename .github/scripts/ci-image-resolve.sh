#!/usr/bin/env bash
# ci-image-resolve.sh <image> <key>
#
# Prints the digest reference (ghcr.io/openctemio/ci-images/<image>@sha256:...)
# of the CI image for <image> at content <key> when one exists AND its build
# provenance attestation proves that this repository's build-images.yml built
# it on a ref we trust; exits 1 (prints nothing) otherwise, and the caller
# builds the image. A tag is only a lookup hint: what is trusted is the digest
# plus a verified attestation (signer workflow, repository, source ref, not a
# self-hosted runner), so overwriting or planting a tag gains nothing.
#
# Candidates, in order:
#   <key>             pushed by develop or main only; the attestation's source
#                     ref must be refs/heads/develop or refs/heads/main. A
#                     merge-queue or pull-request build never satisfies it.
#   q-<sha>-<key>     pushed by a merge-queue run for commit <sha>. Only tried
#                     when this run is itself a merge-queue run (GITHUB_REF is
#                     refs/heads/gh-readonly-queue/..., GITHUB_SHA is <sha>),
#                     and the attestation's source ref must equal GITHUB_REF
#                     exactly: another queue entry's image is never accepted.
# A pull request never pushes, so it has no candidate of its own.
#
# Age. An image is only as current as the packages it was built with, and an
# advisory can land after it was built (image-guard then fails every run that
# reuses it). So an image whose build time (the `created` field of its image
# config, part of the attested digest) is older than CI_IMAGE_MAX_AGE_HOURS
# (default 6; 0 turns the check off) counts as missing: the caller rebuilds it
# (build-images.yml builds the OS patch stages with no cache), and a develop
# push re-tags the plain key with the fresh image. An image with no readable
# build time is treated as too old.
# The age is measured at one moment per workflow run, not at each lookup: the
# deciding step (build-images.yml `plan`) records the time and every later
# resolution of the same run passes it as CI_IMAGE_NOW (epoch seconds). Without
# it, an image 5h59m old at the decision would be "too old" a few minutes later,
# when the run collects its digests, and the run would fail on an image it had
# rightly chosen to reuse. Unset, the current time is used.
#
# The build time is the image config's org.opencontainers.image.created label
# when present (build-images.yml sets it on every build), else its `created`
# field. The label is needed because a build that is fully served from the
# layer cache reuses the cached config, `created` included: such a rebuild
# would carry the old time and never become fresh, so every later run would
# rebuild and then reject it.
#
# Environment: CI_IMAGE_MAX_AGE_HOURS, CI_IMAGE_NOW, REGISTRY (default ghcr.io/openctemio/ci-images), REPO
# (owner/name, default $GITHUB_REPOSITORY), GITHUB_REF and GITHUB_SHA of the
# consumer, GH_TOKEN (for gh attestation verify).
set -euo pipefail
image="${1:?image}" key="${2:?key}"
REGISTRY="${REGISTRY:-ghcr.io/openctemio/ci-images}"
REPO="${REPO:-${GITHUB_REPOSITORY:?REPO or GITHUB_REPOSITORY}}"
max_age_h="${CI_IMAGE_MAX_AGE_HOURS:-6}"
[[ "$max_age_h" =~ ^[0-9]+$ ]] || { echo "ci-image-resolve: bad CI_IMAGE_MAX_AGE_HOURS" >&2; exit 2; }
now="${CI_IMAGE_NOW:-$(date +%s)}"
[[ "$now" =~ ^[0-9]{1,12}$ ]] || { echo "ci-image-resolve: bad CI_IMAGE_NOW" >&2; exit 2; }
signer="${REPO}/.github/workflows/build-images.yml"
trusted_re='^refs/heads/(develop|main)$'
queue_re='^refs/heads/gh-readonly-queue/.+$'

fresh() { # <image ref by digest>: built within the last max_age_h hours
  [ "$max_age_h" = 0 ] && return 0
  local created ts
  created="$(docker buildx imagetools inspect "$1" --format '{{json .Image}}' 2>/dev/null | jq -r '.config.Labels["org.opencontainers.image.created"] // .created // empty' 2>/dev/null)" || return 1
  [ -n "$created" ] || return 1
  ts="$(date -d "$created" +%s 2>/dev/null)" || return 1
  [ $(( now - ts )) -le $(( max_age_h * 3600 )) ]
}

try() { # <tag> <source-ref regex> [<exact source ref>: when given, only this ref matches]
  local tag="$1" re="$2" exact="${3:-}" digest json
  digest="$(docker buildx imagetools inspect "${REGISTRY}/${image}:${tag}" --format '{{.Manifest.Digest}}' 2>/dev/null)" || return 1
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
  json="$(gh attestation verify "oci://${REGISTRY}/${image}@${digest}" --repo "$REPO" \
            --signer-workflow "$signer" --deny-self-hosted-runners --format json 2>/dev/null)" || return 1
  # At least one verified attestation was made on a ref matching <re>, for a
  # build of this repository's workflow.
  jq -e --arg re "$re" --arg exact "$exact" --arg repo "$REPO" \
    'any(.[]; (.verificationResult.signature.certificate.sourceRepositoryRef // "") as $r
              | if $exact != "" then $r == $exact else ($r | test($re)) end)
     and all(.[]; (.verificationResult.signature.certificate.sourceRepositoryURI // "") | endswith("/" + $repo))' \
    <<<"$json" >/dev/null || return 1
  fresh "${REGISTRY}/${image}@${digest}" || { echo "ci-image-resolve: ${image}:${tag} is older than ${max_age_h}h or has no build time" >&2; return 1; }
  echo "${REGISTRY}/${image}@${digest}"
}

try "$key" "$trusted_re" && exit 0
ref="${GITHUB_REF:-}" sha="${GITHUB_SHA:-}"
if [[ "$ref" =~ $queue_re ]]; then
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "ci-image-resolve: bad GITHUB_SHA" >&2; exit 2; }
  try "q-${sha}-${key}" "$queue_re" "$ref" && exit 0
fi
exit 1
