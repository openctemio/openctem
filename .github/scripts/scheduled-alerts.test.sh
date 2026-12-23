#!/usr/bin/env bash
# Tests scheduled-alerts.sh with a fake gh that records its writes.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'find "$tmp" -delete' EXIT
mkdir "$tmp/wf" "$tmp/bin"
printf 'on:\n  schedule:\n    - cron: "1 1 * * *"\n' | tee "$tmp/wf/night.yml" >"$tmp/wf/web-e2e.yml"
printf 'on:\n  push:\n' >"$tmp/wf/push.yml"
cat >"$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
case "$1 $2" in
  "issue list") printf '%s' "$ISSUES" ;;
  "label create") ;;
  api*)
    echo "read $2" >>"$CALLS"
    [[ "$RUN" != broken ]] || exit 1
    printf '%s' "$RUN" | jq -r "$4" ;;
  *) echo "$1 $2 $*" >>"$CALLS" ;;
esac
GH
chmod +x "$tmp/bin/gh"
fail=0
now=$(date -u +%s)
# runs AGE_HOURS "CONCLUSION URL"...: the newest first; "-" is still running.
runs() {
  local at c; at="$(date -u -d "@$((now - $1 * 3600))" +%FT%TZ)"; shift
  for c in "$@"; do jq -n --arg at "$at" --arg c "${c%% *}" --arg u "${c#* }" '{created_at:$at, html_url:$u, conclusion:(if $c == "-" then null else $c end)}'; done | jq -sc '{workflow_runs:.}'
}
check() { # check NAME ISSUES RUN WANT_RC WANT_WRITE(regex, "" = none)
  : >"$tmp/calls"; rc=0
  ISSUES="$2" RUN="$3" CALLS="$tmp/calls" PATH="$tmp/bin:$PATH" REPO=o/r "$here/scheduled-alerts.sh" "$tmp/wf" >/dev/null 2>&1 || rc=$?
  writes="$(grep -v '^read' "$tmp/calls" | tr '\n' ' ' || true)"
  if [[ "$rc" != "$4" ]] || { [[ -z "$5" ]] && [[ -n "$writes" ]]; } || [[ ! "$writes" =~ $5 ]]; then
    echo "FAIL $1: exit $rc, wrote '$writes'"; fail=1
  else echo "ok $1"; fi
}
title="Scheduled workflow fails: night.yml"
known='[{"number":7,"title":"'"$title"'","body":"failed: https://x/1"},{"number":8,"title":"other","body":""}]'
check "a failure opens an issue" "[]" "$(runs 5 "failure https://x/1")" 0 "^issue create .*night.yml"
check "a timeout opens one too" "[]" "$(runs 5 "timed_out https://x/1")" 0 "^issue create"
check "the same failed run says nothing twice" "$known" "$(runs 5 "failure https://x/1")" 0 ""
check "the next failed run updates the link" "$known" "$(runs 5 "failure https://x/2")" 0 "^issue edit issue edit 7 .*https://x/2"
check "a pass closes it" "$known" "$(runs 5 "success https://x/2")" 0 "^issue close issue close 7 "
check "a run in progress keeps the last result" "[]" "$(runs 1 "- https://x/3" "failure https://x/2")" 0 "^issue create .*https://x/2"
check "a pass with nothing open" "[]" "$(runs 5 "success https://x/2")" 0 ""
check "a daily schedule that stopped opens an issue" "[]" "$(runs 49 "success https://x/2")" 0 "^issue create .*No scheduled run since"
check "and says it once" '[{"number":7,"title":"'"$title"'","body":"No scheduled run since '"$(date -u -d "@$((now - 49 * 3600))" +%F)"'"}]' "$(runs 49 "success https://x/2")" 0 ""
check "one missed run is not yet stopped" "[]" "$(runs 47 "success https://x/2")" 0 ""
sed -i 's/1 1 \* \* \*/1 1 * * 1/' "$tmp/wf/night.yml"
check "a weekly schedule may be 13 days old" "[]" "$(runs 312 "success https://x/2")" 0 ""
check "a weekly schedule that stopped" "[]" "$(runs 340 "success https://x/2")" 0 "No scheduled run since"
sed -i "s/1 1 \* \* 1/17 *\/6 * * */" "$tmp/wf/night.yml"
check "every 6 hours, 13 hours ago" "[]" "$(runs 13 "success https://x/2")" 0 "No scheduled run since"
check "no scheduled run yet" "[]" '{"workflow_runs":[]}' 0 ""
check "runs that cannot be read fail this workflow" "$known" "broken" 1 ""
: >"$tmp/calls"
ISSUES="[]" RUN='{"workflow_runs":[]}' CALLS="$tmp/calls" PATH="$tmp/bin:$PATH" REPO=o/r "$here/scheduled-alerts.sh" "$tmp/wf" >/dev/null
if [[ "$(grep -c '^read' "$tmp/calls")" == 1 ]]; then echo "ok reads only scheduled workflows without their own issue"; else echo "FAIL reads: $(cat "$tmp/calls")"; fail=1; fi
exit $fail
