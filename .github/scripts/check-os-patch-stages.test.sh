#!/usr/bin/env bash
# Tests for check-os-patch-stages.sh, on a fixture and on the real files.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'find "$tmp" -delete' EXIT
fail=0
df="$tmp/Dockerfile" wf="$tmp/wf.yml"
cat > "$df" <<'D'
FROM alpine:3.24 AS alpine-patched
ARG OS_PATCH_EPOCH=2026-12-01
RUN apk upgrade --no-cache libssl3
FROM scratch AS console
FROM alpine:3.24 AS alpine-patched-prod
ARG OS_PATCH_EPOCH=2026-12-01
RUN apk upgrade --no-cache libssl3
D
cat > "$wf" <<'W'
          context: web
          no-cache-filters: alpine-patched,alpine-patched-prod,console
          context: web
          no-cache-filters: alpine-patched,alpine-patched-prod
W
ok()   { bash "$here/check-os-patch-stages.sh" "$df" "$wf" >/dev/null 2>&1 || { echo "FAIL: $1 (want pass)"; fail=1; }; }
bad()  { bash "$here/check-os-patch-stages.sh" "$df" "$wf" >/dev/null 2>&1 && { echo "FAIL: $1 (want fail)"; fail=1; } || true; }
ok "fixture"
sed -i '2d' "$df"; bad "stage without the epoch"
sed -i 's/^FROM alpine:3.24 AS alpine-patched$/&\nARG OS_PATCH_EPOCH=1/' "$df"; ok "epoch restored"
sed -i '0,/alpine-patched-prod,console/s//alpine-patched,console/' "$wf"; bad "a filter list missing a stage"
sed -i '/no-cache-filters/{x;s/^/x/;/^xx$/{x;d};x}' "$wf"; bad "a web build without filters"
( cd "$here/../.." && bash .github/scripts/check-os-patch-stages.sh ) || { echo "FAIL: real files"; fail=1; }
[ "$fail" = 0 ] && echo "check-os-patch-stages: ok"
exit "$fail"
