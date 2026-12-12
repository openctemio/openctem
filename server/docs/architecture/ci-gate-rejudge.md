# CI gate: verdict revisions and re-judging after a decision

A merge request the OpenCTEM gate blocked reopens when the security team
makes a final decision in the platform, without a new push or a rescan.
Design decisions: RFC-077 section 9 (`docs/rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md`).

## What reopens a merge request

| Trigger | Where | Subject of the job |
|---|---|---|
| A finding moved to `false_positive`, `duplicate` or `accepted` (status change, approval, bulk dismiss) | `finding.VulnerabilityService.afterStatusChange` | the finding |
| A suppression rule fully approved (not pending more approvals) and active | `suppression.Service.ApproveRule` | the rule |
| A developer re-runs the "OpenCTEM gate" check on GitHub (`check_run` `rerequested`) | `scmapp.Service` App webhook | the latest run of the pull request |
| An owner resumes a paused person (circuit breaker) | CI settings `PUT` | a run on each held commit |

Only applied moves reach the hook: a pending false-positive request or a
rule still waiting for approvals changes no status and reopens nothing. An
accepted risk opens the gate only with an end date (the gate reads it).

Each trigger queues one `ci_rejudge` durable job (`docs/architecture/durable-jobs.md`),
due 20 seconds later; a new trigger for the same subject replaces the
pending job and moves it out again, so a bulk dismiss re-judges each
finding once. The payload holds the cause and the person (never a tenant):
the tenant is the job row's.

## The re-judge

```
ci_rejudge job (tenant from the row)
  switch off (tenants.ci_reopen_on_decision) or no head check wired  → done
  RejudgeCommits: for each pull request of the tenant with a run in the last 14 days,
      its head = the commit of its latest run (any status);
      keep heads with a failing, verified, non-fork run that has a snapshot and
      recorded the finding (or is on the rule's repository, or is the subject run)
  per head commit:
    CommitRuns: latest verdict of each pipeline on the commit, and every run being judged
      a run being judged (a new scan, a fresh attempt)         → busy: queued again in 5 min
                                                                 (waits at most the pipeline window + 1 h)
    cheap look: which failing runs pass with today's decisions → none: unchanged
    code host: request open and this commit is its head        → else stale, nothing
    AppendCommitRevisions (one transaction):
      lock every run on the commit (id order); a run being judged → busy
      Build: re-judge each failing run from its snapshot
      reopen = the commit failed before and passes after
      if reopen: holds and circuit breaker (below)             → held, nothing appended
      append revision N+1 per revised run, update ci_runs, queue its decoration
  audit ci_run.rejudged per revision; owner notice on a serious reopen
```

- **Snapshot.** Every CI evaluation stores `ci_runs.policy_snapshot`: the
  policy as applied (after the repository file tightened it), the baseline
  comparison (which fingerprints were new), the run's own failures (scan
  failures, uploads not applied, no results, failed or missing
  capabilities, too many findings) and the judged findings as they were
  (severity, KEV, EPSS, fix available, type, rule, path). A re-judge takes
  only the decisions from the findings as they are now (status, an
  accepted risk's end date, suppression, and the active rules and
  break-glass), and calls the same `Evaluate`. A severity, KEV, EPSS or fix
  change is not a decision and changes nothing; the run's own failures are
  never cleared. A run without a usable snapshot (judged before
  revisions, the sweeper's "not judged", over 10 000 new fingerprints or
  5 000 findings, a judged finding gone from the repository) is never
  re-judged.
- **A decision must open it.** A revision is appended only when at least
  one finding that blocked the previous verdict carries a final decision
  now. A re-run of the check, or anything else, never opens a run by
  itself.
- **The commit is the unit.** The check of a commit is the strictest of
  each pipeline's latest verdict on it, so one failing pipeline keeps it
  red. A decision that opens one run of the commit revises that run; the
  commit reopens when the last failing run passes.
- **Only passes are appended** in P0.1: a re-judge never turns a pass into a
  fail (reopening a decision is open work), and a run that still fails is
  left as it is.
- **Decoration.** Each revision queues the run's decoration
  (`DecorationJob`), which posts the check or status computed over every
  pipeline on the commit at post time, so the last post is the commit's
  current state. A post that raced with a newer revision is queued again
  (`FinishDecoration` compares the revision).

## Retried jobs

| Job | What happens |
|---|---|
| A retried gate-only job (asks for the verdict, uploads nothing) | joins the evaluated run; `evaluate` returns the run's latest revision (a pass a re-judge appended, or the stored failure). The job cannot change it. |
| A retried scan job (uploads) | joins the evaluated aggregate run; its first upload opens it again (`ReopenForAttempt`, only for a token issued after the verdict) and the run is judged fresh with the decisions and policy of now, as revision N+1 (cause `evaluate`). The earlier failures are carried until a report of the same capability arrives. |

A token of the judged attempt never opens the run again. An extra upload of
another pipeline can only add a verdict to the commit, never replace a
failing one.

## Durable jobs

One pending `ci_rejudge` job per cause, subject and person (the row's
`subject_id` is a key derived from the three; the subject travels in the
payload): one person's burst of decisions on a finding is judged once, but a
second person's decision, a check re-run and an owner's release are never
replaced by one another, so no release is lost and every decision is
counted against its own person.

## Circuit breaker

A stolen account with decision rights could open many merge requests at
once. The breaker counts serious reopens (a secret, a known-exploited or a
critical finding unblocked) per person and pull request in the last hour,
since the person's last resume.

- Past 20, the person is paused (`ci_reopen_pauses`), the owners and
  administrators are told (`ci.gate_reopened`), and the reopen is held
  (`ci_reopen_holds`), never dropped. While paused, every reopen of theirs is
  held too. Their decisions still apply to findings.
- A commit with a hold is not reopened by anyone else's re-judge or by a
  check re-run.
- A re-judge no person asked for (a check re-run, a decision without a
  user) is counted and held under one "no person" id per organization,
  which owners resume the same way.
- Reopens and resumes of one person are serialized by an advisory lock, so
  a reopen racing a resume never leaves a hold behind. A hold whose person
  is no longer paused (an orphan) blocks nothing; it is listed with
  `paused: false` and resuming again releases it.
- An owner resumes the person (CI settings, `resume_reopen_user_ids`): the
  pause ends, the count restarts, and each held commit gets a re-judge job
  marked released, all in one transaction. A released job skips that
  person's own count, not another person's hold.

## Settings API

`GET /api/v1/ci/settings` (`ci:read`): `reopen_on_decision`, `reopen_paused`
(user id, paused at, reopens, held merge requests, paused; the no-person
id `00000000-0000-4000-8000-0000000c1a00` stands for re-judges no person
asked for), `require_oidc`,
`runner_release`. `PUT` (`ci:write`, recent sign-in): `reopen_on_decision`,
`require_oidc`, and `resume_reopen_user_ids` for owners only (403
otherwise). Every change is audited at high severity
(`ci_settings.updated`, `ci_settings.reopen_resumed`); an owner resuming
themselves is allowed (the route needs re-verification when the organization requires it, and a sole owner
has nobody else) and audited as critical.

## Exit of a managed job

A verdict answered to a GitHub job carries `decided_by: "github_check"` when
the organization's App posts the OpenCTEM gate check for it (active
installation, verified commit, not a fork event on the base commit). A
runner in managed mode exits 0 after a successful upload, and branch
protection on the App check decides; a re-judge then turns the check green
without a job re-run. Without the field the job's own exit decides (fail
closed). A job whose scan failed exits non-zero either way.

## Threat model

| Threat | Control |
|---|---|
| A re-judge used to bypass the gate | Final decisions only; the first verdict's policy and failures; same `Evaluate` |
| A new push inherits a pass | Only the head commit of a pull request's latest run; code host must report it open with that head; stale or closed requests skipped |
| Cross-tenant re-judge | Tenant from the durable job row, never the payload; every query tenant-scoped; webhook tenant from the verified, active installation of the repository's own account; negative tests |
| Forged or replayed check re-run | Signature, delivery once per 24 h, `check_run.app.id` must be this App and the name the gate's; the re-judge reads only platform decisions |
| Mass reopen from a stolen account | Circuit breaker holds, owner notice, audit, organization switch |
| Rewriting history | `ci_run_verdicts` append-only: no update (trigger), no delete except with its run (trigger), first verdict kept |
| A finding's facts changed to open a run (severity, KEV, EPSS, fix) | Frozen in the snapshot; a revision needs a final decision on a blocking finding |
| A scan in flight while the commit goes green | Running runs make the commit busy; the re-judge waits |
| Information in public merge requests | The revision view counts decisions by kind and names no person; logs and alerts carry ids and counts, never finding values or secrets |
| Unknown state | Every doubt (no snapshot, no head check, code-host error, fork, unverified commit, unreadable setting) means no re-judge; code-host errors retry the job |

## Key files

- `pkg/domain/cirun/revision.go`: snapshot, revision types, commit aggregate, repository interface.
- `internal/app/cirun/rejudge.go`: the service, queue, payload, check re-run.
- `internal/app/cirun/decorate.go`: `DecorationJob.HeadIsCurrent`.
- `internal/infra/postgres/ci_run_revision_repository.go`: candidates, locked append, breaker, holds, resume.
- `internal/infra/jobs/durable_jobs.go`: `CIRejudgeHandler`.
- `internal/app/scmapp/check_run_events.go`: the `check_run` webhook.
- Tests: `internal/infra/postgres/ci_rejudge_db_test.go`, `internal/app/cirun/rejudge_test.go`,
  `pkg/domain/cirun/revision_test.go`, `tests/integration/migration_ci_run_verdict_revisions_test.go`.
