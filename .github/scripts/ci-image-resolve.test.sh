#!/usr/bin/env bash
# Tests for ci-image-resolve.sh with stubbed docker and gh.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'find "$tmp" -delete' EXIT
mkdir "$tmp/bin"
D=sha256:$(printf 'a%.0s' $(seq 64))
cat > "$tmp/bin/docker" <<STUB
#!/usr/bin/env bash
# docker buildx imagetools inspect <ref> --format ...
case "\$4" in *:missing*) exit 1 ;; esac
# the build time of the image (--format '{{json .Image}}'): STUB_AGE_H hours ago (default 1), STUB_NOTIME=1 = no created field
case "\$*" in *json*) [ "\${STUB_NOTIME:-0}" = 1 ] && { echo '{}'; exit 0; }
  l=''; [ -n "\${STUB_LABEL_AGE_H:-}" ] && l=",\"config\":{\"Labels\":{\"org.opencontainers.image.created\":\"\$(date -u -d "\${STUB_LABEL_AGE_H} hours ago" +%Y-%m-%dT%H:%M:%SZ)\"}}"
  printf '{"created":"%s"%s}\n' "\$(date -u -d "\${STUB_AGE_H:-1} hours ago" +%Y-%m-%dT%H:%M:%S.123456789Z)" "\$l"; exit 0 ;; esac
# STUB_ONLY_TAG: only this tag exists (others are missing); unset: every tag exists
if [ -n "\${STUB_ONLY_TAG:-}" ]; then case "\$4" in *":\$STUB_ONLY_TAG") ;; *) exit 1 ;; esac; fi
echo "$D"
STUB
cat > "$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
# the attestation the test wants: STUB_REF = source ref, STUB_REPO = source repo, STUB_FAIL=1 = no attestation
[ "${STUB_FAIL:-0}" = 1 ] && exit 1
printf '[{"verificationResult":{"signature":{"certificate":{"sourceRepositoryRef":"%s","sourceRepositoryURI":"https://github.com/%s"}}}}]\n' "$STUB_REF" "${STUB_REPO:-openctemio/openctem}"
STUB
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" REPO=openctemio/openctem
fail=0
run() { bash "$here/ci-image-resolve.sh" "$@" 2>/dev/null; }
ok()   { local n="$1"; shift; out="$(run "$@")" && [ "$out" = "ghcr.io/openctemio/ci-images/${img:-api}@$D" ] || { echo "FAIL: $n (want a digest ref)"; fail=1; }; }
none() { local n="$1"; shift; if run "$@" >/dev/null; then echo "FAIL: $n (want no match)"; fail=1; fi; }

Q=refs/heads/gh-readonly-queue/develop/pr-1-abc
SHA=$(printf 'b%.0s' $(seq 40))
unset GITHUB_REF GITHUB_SHA STUB_ONLY_TAG
# --- plain key: only develop and main
export STUB_REF=refs/heads/develop;                       ok "develop build" api k1
export STUB_REF=refs/heads/main;                          ok "main build" api k1
export STUB_REF=$Q;                                       none "queue attestation under the plain key" api k1
export GITHUB_REF=$Q GITHUB_SHA=$SHA STUB_REF=$Q STUB_ONLY_TAG=k1; none "queue attestation under the plain key, from a queue run" api k1
unset GITHUB_REF GITHUB_SHA STUB_ONLY_TAG
export STUB_REF=refs/pull/7/merge;                        none "PR build under the plain key" api k1
export STUB_REF=refs/heads/feature-x;                     none "branch build" api k1
export STUB_REF=refs/heads/develop STUB_REPO=evil/openctem; none "other repository" api k1
export STUB_REPO=openctemio/openctem STUB_FAIL=1;         none "no attestation" api k1
unset STUB_FAIL
export STUB_REF=refs/heads/develop;                       none "missing tag" api missing
# --- queue tag q-<sha>-<key>: only the consumer's own queue ref
export STUB_ONLY_TAG=q-$SHA-k1
export GITHUB_REF=$Q GITHUB_SHA=$SHA
export STUB_REF=$Q;                                       ok "own queue ref's tag" api k1
export STUB_REF=refs/heads/gh-readonly-queue/develop/pr-2-def; none "another queue ref's tag" api k1
export STUB_REF=refs/heads/develop;                       none "develop attestation on a queue tag" api k1
export STUB_REF=refs/pull/7/merge;                        none "PR attestation on a queue tag" api k1
export STUB_REF=$Q STUB_REPO=evil/openctem;               none "queue tag from another repository" api k1
export STUB_REPO=openctemio/openctem
# a queue tag is never looked up by a consumer that is not a queue run
export GITHUB_REF=refs/pull/7/merge STUB_REF=$Q;          none "queue tag from a PR consumer" api k1
export GITHUB_REF=refs/heads/develop STUB_REF=$Q;         none "queue tag from a develop consumer" api k1
# and the SHA must be the consumer's own (another commit's q tag does not exist)
export GITHUB_REF=$Q GITHUB_SHA=$(printf 'c%.0s' $(seq 40)) STUB_REF=$Q; none "queue tag of another commit" api k1
unset GITHUB_REF GITHUB_SHA STUB_ONLY_TAG
# --- age: an image older than CI_IMAGE_MAX_AGE_HOURS (default 6) counts as missing
export STUB_REF=refs/heads/develop
export STUB_AGE_H=5;                                      ok "5h old, inside the default 6h" api k1
export STUB_AGE_H=7;                                      none "7h old, past the default 6h" api k1
CI_IMAGE_MAX_AGE_HOURS=8 STUB_AGE_H=7 ok "7h old, inside 8h" api k1
CI_IMAGE_MAX_AGE_HOURS=8 STUB_AGE_H=9 none "9h old, past 8h" api k1
CI_IMAGE_MAX_AGE_HOURS=0 STUB_AGE_H=900 ok "age check off" api k1
STUB_NOTIME=1 none "no build time is too old" api k1
CI_IMAGE_MAX_AGE_HOURS=x none "bad max age" api k1
# a stale plain key must not hide a fresh queue image of the consumer's own ref
export GITHUB_REF=$Q GITHUB_SHA=$SHA STUB_REF=$Q STUB_ONLY_TAG=q-$SHA-k1 STUB_AGE_H=1; ok "fresh queue tag" api k1
export STUB_AGE_H=7;                                      none "stale queue tag" api k1
unset GITHUB_REF GITHUB_SHA STUB_ONLY_TAG STUB_AGE_H STUB_NOTIME
# --- one decision per run: an image fresh at decision time stays usable later
# in the same run. The plan job records CI_IMAGE_NOW; the image is 5.9h old then
# and over 6h old by the time `collect` resolves it again (here: 5h and 7h).
export STUB_REF=refs/heads/develop
decided=$(date +%s)
export STUB_AGE_H=7                                       # the image's age at the later lookup
CI_IMAGE_NOW=$(( decided - 7200 )) ok "fresh at decision time (5h), looked up again at 7h with the run's time" api k1
none "same image, looked up again with no run time" api k1
CI_IMAGE_NOW=$(( decided + 0 )) none "an image already stale at decision time stays stale" api k1
export STUB_AGE_H=1; CI_IMAGE_NOW=$(( decided - 7200 )) ok "image built after the decision time counts as fresh" api k1
CI_IMAGE_NOW=abc none "bad run time" api k1
# a rebuild served wholly from the layer cache keeps the cached config's old
# `created`; the build-time label says when it was really built
export STUB_AGE_H=900
STUB_LABEL_AGE_H=1 ok "old created, fresh build label" api k1
STUB_LABEL_AGE_H=9 none "old created, stale build label" api k1
none "old created, no label" api k1
unset STUB_AGE_H
run api k1 'x;y' >/dev/null 2>&1 && true
# the attestation check refuses self-hosted runners
grep -q -- '--deny-self-hosted-runners' "$here/ci-image-resolve.sh" || { echo "FAIL: --deny-self-hosted-runners missing"; fail=1; }
[ "$fail" = 0 ] && echo "ci-image-resolve: ok"
exit "$fail"
