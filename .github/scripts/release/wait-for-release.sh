#!/usr/bin/env bash
# wait-for-release.sh TAG [--repo OWNER/NAME] [--timeout SECONDS] [--interval SECONDS]
#
# Waits until the GitHub release for TAG exists (`gh release view`). The Release
# workflow creates it and Docker Publish uploads assets to it; both start on
# the same tag push and run in parallel, so an upload can come first. Polls
# every 30 s for up to 30 minutes by default. Exit 0 once the release exists;
# exit 1 with the reason (timeout, last gh error) when it does not.
set -uo pipefail

TAG="${1:-}"
[[ -n "$TAG" ]] || { echo "usage: $0 TAG [--repo OWNER/NAME] [--timeout S] [--interval S]" >&2; exit 2; }
shift
REPO="${GITHUB_REPOSITORY:-}"
TIMEOUT=1800
INTERVAL=30
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) REPO="$2"; shift ;;
    --timeout) TIMEOUT="$2"; shift ;;
    --interval) INTERVAL="$2"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ -n "$REPO" ]] || { echo "--repo (or GITHUB_REPOSITORY) is required" >&2; exit 2; }

waited=0
while :; do
  if err="$(gh release view "$TAG" -R "$REPO" 2>&1 >/dev/null)"; then
    echo "wait-for-release: release $TAG exists (waited ${waited}s)"
    exit 0
  fi
  if [[ "$waited" -ge "$TIMEOUT" ]]; then
    echo "::error::release $TAG did not appear in $REPO within ${TIMEOUT}s; the Release workflow creates it (check that run). Last gh answer: ${err:-none}" >&2
    exit 1
  fi
  echo "wait-for-release: release $TAG not there yet (${waited}s of ${TIMEOUT}s): ${err:-no answer}"
  sleep "$INTERVAL"
  waited=$((waited + INTERVAL))
done
