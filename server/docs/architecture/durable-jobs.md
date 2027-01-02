# Durable jobs

Background work that must not be lost is a row in `durable_jobs`, written in
the same database transaction as the change that needs it, and run by a
worker that retries it. Redis is not involved: a Redis restart, eviction or
outage cannot drop these jobs.

## Kinds (shipped)

| Kind | Queued by | Runs |
|---|---|---|
| `jira_status_sync` | a finding status change, single or bulk, of a finding linked to a ticket (`VulnerabilityService`) | `jira.SyncService.SyncFindingStatus` |
| `github_status_sync` | the same status change (a finding links to at most one provider; the other push is a no-op) | `ticketing.GitHubTicketService.SyncFindingStatus` |
| `invitation_email` | creating an invitation, and resending one (token rotation) | `auth.EmailService.SendTeamInvitationEmail` (tenant SMTP, then platform e-mail) |
| `ci_rejudge` | a final decision the CI gate honors (finding status, suppression rule approved), a re-run of the GitHub gate check, an owner releasing held reopens; queued with a 20 s delay after the decision commits (`DurableJobRepository.Enqueue`), or in the resume transaction | `cirun.Service.Rejudge` (`docs/architecture/ci-gate-rejudge.md`) |
| `finding_recheck` | a fix report (a finding going to `fix_applied`) in the same transaction as the status change, or a re-check a retest limit refused | not the durable-jobs controller: the retest scheduler (see below) |

## Re-checks after a fix report

A `finding_recheck` row says that a re-check of a finding was asked for and has
not started. It is removed when the check starts. While a retest limit refuses
the check, the row stays and the retest scheduler (every minute, every replica)
serves it under the same limits: oldest first within an organization, at most
200 rows of one organization and 1000 in all per pass, taken in turns between
organizations. It does not depend on the organization's automatic re-test
setting, because a person already asked.

A row ends without a check when the finding left `fix_applied` or was deleted,
when a check of the finding ran meanwhile, when the scope no longer allows the
target, or after 72 hours. The last two are written on the finding as "not
checked". Findings refused before this kind existed have no row and are not
picked up.

The limits are those of a retest: one check per finding in 10 minutes, 3
running per asset, 50 running per organization for checks the platform starts.
Template checks and plain reachability checks count together. One check a
person asks for on one finding (`POST /findings/{id}/validate`) has the first
two, is answered 429 with the reason, and does not wait. Concurrent batches can
pass the counts by a few.

The cooldown and the running counts of plain checks read `commands` through
`idx_commands_validate_finding` and `idx_commands_validate_inflight`.

| `audit_entry` | the entries of report intake, in the transaction of the change or around the intake ([spec](../specs/intake-audit-entries.md)); subject = the entry's id | `AuditRepository.CreateOnce` |

`audit_entry` differs from the others: it has its own worker (every 2 s, batch
after batch until none is due), a second job for the same pending subject is
ignored instead of replacing the first (`Kind.KeepsFirst`), and it is never
given up: a content the database refuses is written as a short entry, any other
error is tried again, at most an hour apart
(`openctem_audit_entries_late_total` from the fifth try on).

## How it works

```
service                                   repository (one transaction)
  ctx = durablejob.WithEnqueue(ctx, job)    UPDATE findings ... / INSERT tenant_invitations ...
  repo.Update(ctx, ...)  ───────────────▶   if the write changed a row:
                                              INSERT INTO durable_jobs ... ON CONFLICT (kind, subject_id)
                                                WHERE status = 'pending' DO UPDATE SET payload, next_attempt_at
                                            COMMIT  (both or neither)

durable-jobs controller (every 5 s, every replica)
  UPDATE ... SET status = 'processing', attempts + 1, locked_until = now() + 2 min
    WHERE id IN (SELECT ... due AND kind = ANY(handled kinds) FOR UPDATE SKIP LOCKED LIMIT 50)
  run the handler (1 min timeout)
    ok                         → DELETE the row
    permanent error / 8th try  → status = 'dead', payload cleared, last_error kept
    other error                → status = 'pending', next_attempt_at = now() + 30 s × 2^(n-1) (≤ 1 h)
  a processing row whose lease passed (worker died) is claimed again
```

- **One pending job per subject and kind** (partial unique index): a burst of
  status changes queues one push, and a resend replaces the unsent e-mail of
  the old token. A retry that finds a newer pending job for its subject is
  dropped in its favour.
- **The server clock ran ahead and was set back.** A new job whose creation
  time lies more than 5 minutes in the future is due at once, and so is a retry
  due later than the longest delay (1 hour, `durablejob.MaxDelay`) plus 5
  minutes. A running job whose lease lies too far ahead gets a new lease from
  now, because its worker may be alive.
- **Jobs of closed findings.** `durablejob.WithEnqueueMoved` queues a job made
  from the ids a status write really moved, in its transaction.
- **Idempotent handlers.** A status push reads the finding's current status
  and skips when the ticket already has it; a push for a finding whose status
  did not move, or that is not linked to that provider, does nothing. An
  e-mail is at least once: a worker that dies after sending and before
  deleting the row sends it again.
- **Kinds without a handler are not claimed**, so a replica without SMTP
  leaves invitation e-mails to one that has it.
- **Delayed jobs.** `DurableJobRepository.Enqueue(ctx, delay, jobs...)`
  queues outside another write, due after `delay`; a new job for the same
  pending subject moves its due time out again (a burst of decisions runs
  once). It is used where the change that needs the job has already
  committed in another service (a re-judge after a decision): a failed
  enqueue is logged and the merge request stays blocked until its next run
  (fail closed).

## Security

- **Tenant isolation:** every row carries `tenant_id` (cascade on tenant
  delete); handlers act for the row's tenant only, and every statement that
  touches one row is also scoped by `tenant_id`. A pending row is never
  replaced by a job of another tenant.
- **Secrets:** the invitation link token, which the database otherwise holds
  only as a hash, is in the payload sealed with the application encryption key
  (`APP_ENCRYPTION_KEY`, AES-256-GCM) together with the recipient. It is
  deleted with the row after sending, and cleared when the job is given up.
- **Result of an invitation e-mail:** after the mail server accepted it the
  worker writes `tenant_invitations.email_accepted_at`, only while the
  invitation still has the mailed token. A completed row is deleted, so a
  missing row is not a success. A refusal stores one of five reasons in front of
  `last_error`; `GET /organization/invitations/{invitation_id}/email` returns that
  reason and never the text ([spec](../specs/invitation-mail-result.md)).
- **No echo loop:** only OpenCTEM-initiated status changes queue a push; the
  inbound ticket webhooks update findings through another path.

## Operations

- Dead jobs stay in `durable_jobs` with `status = 'dead'` and `last_error`;
  each is also logged at error level ("durable job given up").
- Upgrade: status pushes and invitation e-mails still queued in Redis by the
  previous version are not run. A status push is caught up by the next status
  change; an invitation can be resent.

## Key files

```
pkg/domain/durablejob/job.go                    kinds, Job, WithEnqueue/FromContext, Store
internal/infra/postgres/durable_job_repository.go  insert in the caller's tx, Claim/Complete/Retry/Bury
internal/infra/postgres/finding_transition.go   status writes queue context jobs in their transaction
internal/infra/postgres/tenant_repository.go    invitation create/resend queue the e-mail job
internal/infra/controller/durable_jobs.go       the worker (claim, run, retry, bury)
internal/infra/jobs/durable_jobs.go             handlers; invitation payload sealing
migrations/002933_durable_jobs.up.sql           the table
```
