#!/usr/bin/env bash
# Tests of e2e-label.sh (a fake `gh`), and of the rule behind it: no workflow
# that reports a required check starts on a label, or its label run would hide
# the real result (GitHub reads the newest run of the workflow).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
d="$(mktemp -d)"; trap 'rm -rf "$d"' EXIT
pass=0 failed=0
ok() { echo "ok:   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
head=1111111111111111111111111111111111111111
mkdir -p "$d/bin"
cat >"$d/bin/gh" <<'STUB'
#!/usr/bin/env bash
# gh api [-X POST] <path> [--jq F]: answers from $FIX, records every POST.
post="" path="" jq="."
shift
while [[ $# -gt 0 ]]; do case "$1" in -X) post=1; shift ;; --jq) jq="$2"; shift ;; *) path="$1" ;; esac; shift; done
if [[ -n "$post" ]]; then echo "${path##*/runs/}" >>"$FIX/posts"; [[ "$path" == */cancel ]] && echo '{"status":"completed"}' >"$FIX/run"; exit 0; fi
case "$path" in
  */actions/runs/900) echo '{"created_at":"2026-01-01T10:05:00Z"}' ;;
  *head_sha=*) cat "$FIX/runs" ;;
  */jobs*) cat "$FIX/jobs" ;;
  */actions/runs/*) cat "$FIX/run" ;;
esac | jq -r "$jq"
STUB
chmod +x "$d/bin/gh"
run() { echo "{\"id\":$1,\"path\":\"$2\",\"head_sha\":\"$head\",\"created_at\":\"$3\"}"; }
# case_ <name> <expected posts> <runs json> <status> <start of the detect job> [job status]
case_() {
  local fix="$d/fix"; mkdir -p "$fix"; find "$fix" -mindepth 1 -delete; : >"$fix/posts"
  echo "{\"workflow_runs\":[$3]}" >"$fix/runs"; echo "{\"status\":\"$4\"}" >"$fix/run"
  echo "{\"jobs\":[{\"name\":\"Detect web changes\",\"status\":\"${6:-completed}\",\"started_at\":\"$5\"}]}" >"$fix/jobs"
  PATH="$d/bin:$PATH" FIX="$fix" REPO=o/r HEAD_SHA=$head RUN_ID=900 POLL=0 bash "$here/e2e-label.sh" >"$fix/out" 2>&1 || echo "exit $?" >>"$fix/posts"
  local got; got="$(paste -sd' ' "$fix/posts")"
  if [[ "$got" == "$2" ]]; then ok "$1"; else bad "$1: \"$got\", want \"$2\""; sed 's/^/      /' "$fix/out"; fi
}
W=.github/workflows/web-e2e.yml before=2026-01-01T10:00:00Z after=2026-01-01T10:05:09Z
case_ "a finished run is re-run" "7/rerun" "$(run 7 $W $before)" completed $before
case_ "a running one is cancelled first" "7/cancel 7/rerun" "$(run 7 $W $before)" in_progress $before
case_ "the newest run of the commit is taken" "8/rerun" "$(run 8 $W $before),$(run 7 $W 2026-01-01T09:00:00Z)" completed $before
case_ "a run that starts after the label reads it itself" "" "$(run 7 $W $after)" in_progress $after
case_ "a run that has not started reads it itself" "" "$(run 7 $W $before)" queued $before queued
case_ "no run yet" "" "" completed $before
case_ "another workflow's run is left alone" "" "$(run 7 .github/workflows/web-ci.yml $before)" completed $before

# The rule. security-gate.yml may listen to labels: each of its runs gives the
# whole verdict, never "nothing to do".
if out="$(python3 - "$root/.github/workflows" <<'PY'
import glob, os, sys, yaml
required = {"API CI OK", "Web CI OK", "E2E OK", "CodeQL OK", "All-in-one OK", "Secret Scanning", "Workflow Lint", "security-gate"}
allowed = {"security-gate.yml"}
seen, wrong = set(), []
for path in sorted(glob.glob(sys.argv[1] + "/*.yml")):
    text = open(path).read(); doc = yaml.safe_load(text); name = os.path.basename(path)
    names = [str(j.get("name", "")) for j in (doc.get("jobs") or {}).values()]
    # The name itself, or one a workflow expression can give ("&& 'E2E OK' ||").
    checks = {r for r in required for n in names if n == r or f"'{r}'" in n}
    seen |= checks
    on = doc.get("on", doc.get(True)) or {}
    pr = (on.get("pull_request") or {}) if isinstance(on, dict) else {}
    if checks and name not in allowed and {"labeled", "unlabeled"} & set(pr.get("types") or []):
        wrong.append(f"{name} reports {sorted(checks)} and starts on a label")
if required - seen: wrong.append(f"no workflow reports {sorted(required - seen)}")
print("\n".join(wrong)); sys.exit(1 if wrong else 0)
PY
)"; then ok "no workflow with a required check starts on a label"; else bad "$out"; fi
echo "$pass passed, $failed failed"
[[ $failed -eq 0 ]]
