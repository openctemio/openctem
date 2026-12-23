#!/usr/bin/env bash
# scheduled-alerts.sh [WORKFLOW_DIR]
#
# Tells the team when a scheduled workflow fails. GitHub mails a failed
# schedule only to the last person who edited its cron line, so a red nightly
# went unnoticed for days. Reads the last completed scheduled run of every
# workflow that has a schedule: a failed one keeps one issue open, a passed one
# closes it. A schedule without a run for more than twice its interval counts as
# failed too: GitHub switches schedules off, and a workflow can be disabled. One
# that never ran is new and says nothing. New scheduled workflows are covered
# without a list to maintain.
#
# Env: GH_TOKEN (actions: read, issues: write), REPO (owner/name).
#
# The issue is public and a failure may be an unfixed weakness, so it names the
# workflow and links the run: never a test name or its output.
set -euo pipefail
: "${REPO:?}"
dir="${1:-.github/workflows}"
label=scheduled-run-failed
# Workflows that keep their own issue.
own=" web-e2e.yml "

# interval FILE -> hours between two scheduled runs, the shortest when there
# are several: "*/N" in the hour field, a weekday, or once a day.
interval() {
  local min hour dom mon dow best=0 h
  while read -r min hour dom mon dow; do
    if [[ "$dow" != "*" ]]; then h=168
    elif [[ "$dom$mon" != "**" ]]; then h=744
    elif [[ "$hour" =~ ^\*/([0-9]+)$ ]]; then h="${BASH_REMATCH[1]}"
    elif [[ "$hour" == "*" ]]; then h=1
    else h=24; fi
    ((best == 0 || h < best)) && best="$h"
  done < <(sed -nE "s/^ *- cron: *['\"]([^'\"]+)['\"].*/\1/p" "$1")
  echo "$best"
}

gh label create "$label" -R "$REPO" --color D93F0B --description "A scheduled workflow fails" >/dev/null 2>&1 || true
issues="$(gh issue list -R "$REPO" --label "$label" --state open --limit 200 --json number,title,body)"
rc=0
while read -r path; do
  file="$(basename "$path")"
  [[ "$own" != *" $file "* ]] || continue
  title="Scheduled workflow fails: ${file}"
  if ! run="$(gh api "repos/${REPO}/actions/workflows/${file}/runs?event=schedule&per_page=5" --jq '.workflow_runs
    | if length == 0 then empty else "\(.[0].created_at | fromdateiso8601) \(map(select(.conclusion != null))[0] | "\(.conclusion) \(.html_url)")" end')"; then
    echo "::warning::the runs of ${file} could not be read"; rc=1; continue
  fi
  [[ -n "$run" ]] || continue
  read -r started conclusion url <<<"$run"
  hours="$(interval "$path")"
  if ((hours > 0 && $(date -u +%s) - started > 2 * hours * 3600)); then
    # The date tells one stop from the next, so the issue is written once.
    conclusion=stopped url="No scheduled run since $(date -u -d "@$started" +%F)"
  fi
  issue="$(jq -c --arg t "$title" 'map(select(.title == $t))[0] // empty' <<<"$issues")"
  n="$(jq -r '.number // empty' <<<"${issue:-null}")"
  case "$conclusion" in
    success)
      [[ -z "$n" ]] || gh issue close "$n" -R "$REPO" --comment "The last scheduled run passed: ${url}" ;;
    skipped | neutral | null) ;;
    *)
      what="The last scheduled run failed (${conclusion}): ${url}"
      if [[ "$conclusion" == stopped ]]; then what="${url}: the schedule or the workflow may be switched off."; fi
      body="${what}

If the cause is a weakness that is not fixed yet, do not describe it here: follow SECURITY.md. This issue closes itself when a scheduled run passes."
      if [[ -z "$n" ]]; then
        gh issue create -R "$REPO" --label "$label" --title "$title" --body "$body"
      elif [[ "$(jq -r .body <<<"$issue")" != *"$url"* ]]; then
        gh issue edit "$n" -R "$REPO" --body "$body"
      fi ;;
  esac
done < <(grep -lE '^  schedule:' "$dir"/*.yml)
exit "$rc"
