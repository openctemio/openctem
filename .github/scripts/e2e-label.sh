#!/usr/bin/env bash
# e2e-label.sh: run the browser suite of a pull request's head again, because a
# label that changes what it runs was added (web-e2e-label.yml).
#
# The labels are read live by the first job of web-e2e.yml ("Detect web
# changes"). So nothing is to do when that job has not started, or started after
# the label; otherwise the newest run is cancelled if it is still going, and
# re-run. A re-run stays the same workflow run: `E2E OK` has one source per commit.
#
# Env: REPO, HEAD_SHA, RUN_ID (this run: its creation is the moment of the label,
#   by GitHub's clock), GH_TOKEN (actions: write). WAIT and POLL in seconds.
set -euo pipefail
workflow=.github/workflows/web-e2e.yml
wait="${WAIT:-600}" poll="${POLL:-10}"
say() { echo "e2e-label: $*"; }
[[ "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]] || { say "bad head commit"; exit 1; }

labeled="$(gh api "repos/$REPO/actions/runs/$RUN_ID" --jq .created_at)"
run="$(gh api "repos/$REPO/actions/runs?event=pull_request&head_sha=$HEAD_SHA&per_page=100" |
  jq -r --arg w "$workflow" --arg h "$HEAD_SHA" '[.workflow_runs[] | select((.path | split("@")[0]) == $w and .head_sha == $h)]
    | sort_by(.created_at, .id) | last // empty | .id')"
if [[ -z "$run" ]]; then say "no run for this commit yet: it will read the label"; exit 0; fi

started="$(gh api "repos/$REPO/actions/runs/$run/jobs?filter=latest&per_page=100" --jq '[.jobs[] | select(.name == "Detect web changes" and .status != "queued") | .started_at][0] // ""')"
# ISO 8601 in UTC sorts as text.
if [[ -z "$started" || "$started" > "$labeled" ]]; then say "run $run reads the label itself"; exit 0; fi

status() { gh api "repos/$REPO/actions/runs/$run" --jq .status; }
if [[ "$(status)" != completed ]]; then
  say "cancelling run $run, which started before the label"
  gh api -X POST "repos/$REPO/actions/runs/$run/cancel" >/dev/null || say "it had just ended"
  end=$((SECONDS + wait))
  until [[ "$(status)" == completed ]]; do
    if ((SECONDS >= end)); then echo "::error::e2e-label: run $run did not stop within ${wait}s; re-run Web E2E by hand"; exit 1; fi
    sleep "$poll"
  done
fi
gh api -X POST "repos/$REPO/actions/runs/$run/rerun" >/dev/null
say "re-running run $run for $HEAD_SHA"
