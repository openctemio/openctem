---
name: merge-queue
description: How a pull request lands on develop through the GitHub merge queue - when it is ready to queue, how to queue it, how to read a merge_group failure (the failed job, not the cancelled ones; annotations for "hung" shards), what to do when two PRs break develop together, and why ratchet baselines only go down. Use when a PR is green and should land, when a queue entry was ejected, or when develop turned red after a merge.
---

Reference: `server/docs/development/ci-cd.md` ("Required checks", "Merge queue", "Fail fast",
"Flaky-test quarantine"). Workflow rules: `.claude/rules/workflow.md`.

## When a PR may be queued
- Every required check green: `API CI OK`, `Web CI OK`, `E2E OK`, `CodeQL OK`, `All-in-one OK`,
  `Secret Scanning`, `Workflow Lint`, `security-gate`.
- Every review thread resolved, bot threads included. A green, approved PR that sits BLOCKED usually has an
  unresolved code-scanning thread: fix or dismiss it with a code-specific reason, then resolve it.
- A `security-sensitive` PR needs the maintainer's `security-ack`. Never add it yourself. A push that changes
  a sensitive file drops the ack, so batch fixes before asking. A merge of the base keeps it; a rebase,
  force-push or retarget does not.
- Not a stacked PR (base must be `develop`), not marked as held by a maintainer, not a draft.

## How it lands
- `gh pr merge <n> --auto` (or "Merge when ready"). On `develop` this queues the PR; the queue builds
  `gh-readonly-queue/develop/pr-<n>-<sha>` (the base plus the groups ahead plus this PR) and runs the full tier
  on it (`merge_group` event).
- Never `gh pr merge --admin`: an admin merge skips the test on the latest develop, and two PRs that are each
  fine alone can break develop together. Never dequeue or push to a queued PR; never `gh pr update-branch`.
- Repositories without branch protection (no queue) merge at once with `--auto`: there, merge only after
  `gh pr checks` shows every check concluded and none failed.

## Reading a queue failure
1. Find the run: `gh run list -R openctemio/openctem --event merge_group --limit 20` and match the
   `pr-<n>` head branch.
2. The failed job is the one with conclusion `failure`. The fail-fast step cancels the group's other runs,
   so `cancelled` jobs are a consequence, not the cause.
3. Read the job log with `gh run view <run> --log-failed`. If the log is cut (a vitest shard that looks like a
   10-minute hang), read the check-run annotations instead:
   `gh api repos/openctemio/openctem/check-runs/<job id>/annotations --jq '.[]|"\(.path):\(.start_line) \(.title)\n\(.message)"'`
4. Classify:
   - **Your change**: fix it with the targeted test, push once, queue again.
   - **Semantic conflict with a PR merged ahead** (both fine alone): reproduce on a local merge of
     `origin/develop`, fix in your branch (merge develop locally with your own identity, no rebase).
   - **Stale e2e spec** for a page someone else changed: update the spec in the PR that changed the page.
   - **Infrastructure** (registry rate limit, runner lost, upstream download gone): not a code bug; re-run the
     failed jobs once it recovers. Do not change code or pins in a hurry.
   - **Flaky test**: reproduce (`go test -race -count=200 -run '^TestX$'`, `npx playwright test
     --repeat-each=20`), then fix or quarantine (`.github/quarantine.yml`, issue, owner, fix date within 14 days).
     Security tests are never quarantined.
5. govulncheck red on every PR at once means a new Go standard-library CVE: bump the `toolchain` in
   `server/go.mod` and the `golang:` base image in `server/Dockerfile` together, in one PR.
6. golangci-lint `--new-from-rev` reporting files you did not touch: your branch lags develop; merge it and
   rerun.

## develop turned red
- Find the first red `push` run on develop and the PR it came from. Land a small fix PR first; hold other
  PRs that would hit the same failure until it merges. Never fix develop with an admin merge of a large change.

## Ratchets only go down
- Debt files record existing violations so new code cannot add more: `web/scripts/kit-restyle-debt.json`,
  `web/scripts/separators-debt.txt`, `web/src/lib/__tests__/*-debt.json` (literal UI text, label floor, dialog
  submit errors, route error states) and the console `CONSOLE_KIT_ALLOWLIST`.
- A PR may lower a count or remove an entry (regenerate with the test's `UPDATE_*=1` variable, which the
  test header names). It never raises a count or adds an entry. If your change needs one, fix the code
  instead.
- The ratchets compare exactly: a PR that removes an entry must be up to date with its base, or the queue
  run fails on a count another PR already lowered. Merge the base and rerun the ratchet test before queueing.
- A change to a layout detector (`web/e2e/helpers/layout-*.ts`, `web/e2e/design/layout-checks.ts`) lands in its
  own PR, swept over every covered route, never inside a page fix.
