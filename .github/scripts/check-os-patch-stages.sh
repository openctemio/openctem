#!/usr/bin/env bash
# check-os-patch-stages.sh [<web/Dockerfile> [<build-images.yml>]]
#
# Every `apk upgrade` stage of the web Dockerfile (alpine-patched*) must (1) take
# the OS_PATCH_EPOCH argument, and (2) be named in the no-cache-filters of every
# web build step of build-images.yml. Otherwise a registry layer cache restores
# the upgrade layer unchanged (same instruction, same base) and the image keeps
# the packages of the day it was first built, which image-guard then refuses.
set -euo pipefail
df="${1:-web/Dockerfile}" wf="${2:-.github/workflows/build-images.yml}"
rc=0
stages="$(sed -nE 's/^FROM .* AS (alpine-patched[A-Za-z0-9_-]*)$/\1/p' "$df")"
[ -n "$stages" ] || { echo "::error file=$df::no alpine-patched stage found"; exit 1; }
for s in $stages; do
  awk -v s="$s" '$0 ~ " AS " s "$" {f=1; next} f && /^FROM / {exit} f && /^ARG OS_PATCH_EPOCH=/ {ok=1} END {exit !ok}' "$df" ||
    { echo "::error file=$df::stage $s has no ARG OS_PATCH_EPOCH"; rc=1; }
done
filters="$(grep -E '^[[:space:]]*no-cache-filters:' "$wf" || true)"
[ -n "$filters" ] || { echo "::error file=$wf::no no-cache-filters"; exit 1; }
builds="$(grep -cE '^[[:space:]]*context: web$' "$wf" || true)"
[ "$(grep -c . <<<"$filters")" -ge "$builds" ] || { echo "::error file=$wf::$builds web build steps but fewer no-cache-filters"; rc=1; }
while IFS= read -r l; do
  for s in $stages; do
    case ",${l#*:}," in *",${s},"* | *", ${s},"*) ;; *) echo "::error file=$wf::no-cache-filters misses $s: $l"; rc=1 ;; esac
  done
done <<<"$filters"
# Every `apk upgrade` in the repository's Dockerfiles upgrades every package, never a named list: a list
# (libssl3 libcrypto3) kept busybox at a version with a fixed HIGH advisory and stopped the merge queue.
while IFS= read -r hit; do
  echo "::error::${hit%%:*}: apk upgrade names packages; upgrade every package (apk upgrade --no-cache)"; rc=1
done < <(grep -rnE --include='Dockerfile*' 'apk upgrade( --no-cache)?( [a-z0-9][a-z0-9.+_-]*)+[[:space:]]*($|&&)' "${3:-.}" 2>/dev/null | grep -vE 'apk upgrade( --no-cache)?[[:space:]]*($|&&)' || true)
exit "$rc"
