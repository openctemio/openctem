# SLA clock and escalation

How a finding's SLA clock starts, and how the escalation job announces an
at-risk deadline and a breach. Deadlines themselves (priority class first,
severity as fallback, tighten-only) are in
[scoring versions](scoring-versions.md#sla-on-a-priority-change); the SLA
status a finding shows is in
[finding status lifecycle](finding-status-lifecycle.md#sla-status-follows-the-status).

## Flow

### Who writes a deadline

```mermaid
sequenceDiagram
  autonumber
  participant W as Writers
  participant A as sla.Applier
  participant S as sla.Service
  participant DB as findings
  Note over W: ingest processor_findings, reclassify.Reclassifier,<br/>vulnmatch.Service, VulnerabilityService create
  W->>A: ApplyBatch(tenant, open findings after priority classification)
  A->>S: SLABatchFuncs: ListByTenant once, asset policy else active default
  S-->>A: DeadlineFunc, KEVCapFunc (nil policy = platform defaults)
  A->>A: start = first_detected_at, or now when a deadline exists
  A->>A: window: priority class days, else severity days, info 0 = none
  A->>A: KEV: min(window, start + kev_cap_days), mark SLAKEVCapped
  A->>A: keep the old deadline unless the new one is earlier
  W->>DB: upsert: LEAST(old, new) for an open finding, closed keeps its own
  Note over W,DB: Policy read error = no deadline on that pass (never a default that would stick)
```

Other writers, each with its own clock start:

| Writer | Code | Deadline |
|---|---|---|
| Regression (scan or retest reopens a resolved finding) | `sla.RegressionRestarter.RestartForRegression`, from `retest.ScanRegressions.HandleRegressions` (trigger `scan`, not for a `ReopenSeenAgain` flap) and `retest.Service` (trigger `retest`) | policy window from now, bounded by the KEV cap for a known exploited vulnerability; `RestartSLA` writes it, `sla_status = on_track` and an `sla_restarted` activity in one transaction, only while open |
| Pentest publication (draft or in review to a published status) | `compliance.PentestService.applySLAOnPublish` | policy window from now, only when the finding has none; a known exploited finding is bounded by the KEV cap |
| Approved severity downgrade | `sla.Applier.RelaxForDecision` | may move later, counted from first detection, still bounded by the KEV cap |
| End of a risk acceptance, withdrawn false positive, branch promotion | see the clock table below | new clock |

The "why this date" block on `GET /api/v1/findings/{id}` comes from `sla.Service.ExplainDeadline` with the same
policy choice (`internal/infra/http/handler/finding_sla_basis.go`). Policies: `GET/POST /api/v1/sla-policies`,
`GET/PUT /api/v1/sla-policies/{id}`, `GET /api/v1/sla-policies/default` (`settings:sla:read`, `settings:sla:write`,
`DELETE` `settings:sla:delete`), `GET /api/v1/assets/{assetId}/sla-policy` (`assets:read`); no module gate.

Preview of "Make default": `GET /api/v1/sla-policies/{id}/default-preview` (`settings:sla:write`, the permission of the
change it previews; read-only). It counts the tenant's open findings the default of the policy's practice governs (no active
policy of their own asset; compliance policies govern compliance findings only), with the candidate's windows applied from each
finding's clock start (`sla_started_at`, else first detection; priority class window first, else severity; the known exploited cap
for a vulnerability policy): `governed`, `earlier` (new deadline before the stored one), `become_overdue` (not overdue today,
past the new deadline now, including findings with no deadline yet) and `later` (new deadline after the stored one; deadlines
only tighten, so these keep theirs). `already_default` is true, with zero counts, for the current default; an inactive or
asset-specific policy answers 400, another tenant's policy 404. One aggregate query over the tenant's open findings; the
windows are computed by the policy entity and passed in as a small class-by-severity table. The preview itself writes
nothing. Making the policy the default queues a recalculation of the tenant's open findings; deadlines only move earlier
(see [the default SLA policy](scoring-versions.md#the-default-sla-policy)).

The same recalculation is queued when a governing policy (the default, or an asset's own, and active) changes its asset,
default or active flag, practice, severity or priority windows, or known exploited cap. A change to a policy that governs
nothing, to the warning threshold, or to the escalation switch queues nothing.

Platform defaults (no policy): P0 2, P1 5, P2 15, P3 30 days; by severity critical 2, high 15, medium 30, low 60,
info none; KEV cap 14 days; warning threshold 80 %. A policy window is 1 to 365 days.

### Escalation pass

```mermaid
sequenceDiagram
  autonumber
  participant C as SLAEscalationController, every 15 min, every replica
  participant DB as Postgres
  participant O as outbox via BreachOutboxAdapter, WarningOutboxAdapter
  loop breach pass, then warning pass, at most 20 batches of 1000
    C->>DB: BEGIN, CTE due: open, not branch_only, notified_at IS NULL,<br/>FOR UPDATE OF f SKIP LOCKED
    C->>DB: UPDATE sla_status, notified_at (guard repeated), INSERT finding_activities
    DB-->>C: rows with tenant_id, title (NULL for pentest), notify
    opt notify (policy escalation_enabled, default true)
      C->>O: PublishTx / PublishWarningTx: EnqueueInTx, same transaction
    end
    alt enqueue fails
      C->>DB: ROLLBACK, the batch stays unannounced for the next tick
    else
      C->>DB: COMMIT
    end
  end
  Note over C: A failed warning pass is logged and never blocks the breach pass.
```

## The clock: `findings.sla_started_at`

`sla_started_at` is when the current clock started. It is written with every
deadline, in the database, so no writer can forget it
(`trg_findings_sla_episode`, migration `finding_sla_episode`):

| Event | `sla_started_at` |
|---|---|
| First deadline | `first_detected_at` (`finding_sla_first_start`) |
| First deadline of a pentest finding (on publication) | now |
| Regression restart (scan or retest) | now, once per reopen: a restart for a reopen that already has a newer clock is skipped |
| End of a risk acceptance | now |
| Withdrawal of an approved false positive (material change) | now |
| Promotion of a branch-only finding | now |
| Tightened deadline, severity change | unchanged |

A writer that starts a new clock sets the column itself; the trigger fills it
for a first deadline and a branch promotion.

## Announcements: once per episode

An **episode** is one clock of one finding while it is open. The escalation
job (`internal/infra/controller/sla_escalation.go`, every 15 minutes on every
replica) announces each episode at most once per kind:

| Kind | Selected when | Writes |
|---|---|---|
| At risk | open, not yet announced at risk or breached, deadline in the future, `now ≥ sla_started_at + threshold % × (deadline − sla_started_at)` (policy `warning_threshold_percent`, default 80) | `sla_status = warning` (when `on_track`), `sla_at_risk_notified_at`, one `sla_warning` timeline row, the `sla_warning` notification |
| Breach | open, not yet announced as breached, deadline passed | `sla_status = overdue`, `sla_breach_notified_at` (and `sla_at_risk_notified_at` when unset, so no warning follows), one `sla_breach` timeline row, the `sla_breach` notification (severity max(high, finding)) |

Findings that exist only on a branch (`branch_only`) and findings of an asset that is out of scope
(`asset_out_of_scope`) are left out of both passes. The governing policy is the one of the finding's practice:
a compliance policy never decides for a vulnerability finding, nor the other way round. The job selects on the notified-at columns, not on `sla_status`, so a breach is
announced whoever set the status: a reopen after the deadline, an
un-suppression, any status change past the deadline (the status trigger sets
`overdue` on its own). A new clock, a reopen of a closed finding, or a deadline moved to a later date that is still
in the future (an approved severity downgrade) clears both
columns, which starts a new episode; closing a finding keeps them.

The state change, the timeline rows and the outbox notifications commit in one
transaction per batch of 1,000 findings (at most 20 batches per tick).
`FOR UPDATE SKIP LOCKED` and the repeated guard in the `UPDATE` make two
replicas announce each episode once. The partial index
`idx_findings_sla_breach_due` holds only open findings with an unannounced
deadline, so a tick reads the newly due rows. Notifications name the finding by
its title (at most 200 characters) and carry its id in the metadata. A pentest
finding is named by its id only: notices go to the tenant's channels, and a
pentest finding is visible only to its campaign members. The
governing policy's `escalation_enabled` decides whether a notification is
sent; the status and the timeline row are written either way.

## Overdue findings in the app

After the two passes the job tells each person, in the product, how many
findings they can see are past their deadline: at most one notice a day, with
or without a notification channel. See
[overdue-notices](../specs/overdue-notices.md).

## Overdue follows the date

An open finding whose deadline has passed is overdue from that instant, on the database clock, whatever word is
stored. An open finding whose deadline was moved ahead is no longer overdue from that instant. A fixed-late
finding (`exceeded`) keeps its word, as does every closed finding.

One condition says this for every read: `vulnerability.OverdueSQL`, `SLAStatusSQL` and `PastDueSQL`
(`pkg/domain/vulnerability/overdue.go`), and `Finding.ReportedSLAStatus` for one finding. The findings list and
its `sla_status` filter, the SLA breakdown, the finding statistics, the open-findings figures, the dashboard and
executive summary, the CVE list, the affected assets of a vulnerability, the daily risk snapshot, the API, the
MCP tools and ticket fields use it. `TestOverdue_NoQueryReadsTheStoredWord` refuses a query that compares the
stored word itself.

The job still writes the word (held and out-of-scope findings excepted): it is what announces a breach, once.
The precomputed dashboard facts count by the stored word, so a widget built on them can be behind the list: up
to the job interval (15 minutes) plus the facts refresh (dirty rows every 30 seconds), longer while more than
20,000 breaches wait for the job. Held findings are never marked by the job and the facts leave them out.

## Days and dates

A date without a time in a deadline filter (`sla_deadline_gte=2027-01-10`) is a day of the organization's time
zone (general settings), UTC when none is set; a value with a time is used as given. The web console counts the
days left or late in that zone when the deadline is two days or more away, and counts hours below that.

Dates written into tickets (Jira and mapped ticket fields) are calendar dates in the same time zone.

## Security

- The job runs across tenants as a system job; every row, timeline entry and
  outbox notification it writes carries the finding's own `tenant_id`, and
  notification delivery filters by that tenant's integrations.
- Announcements cannot be suppressed by moving a status: the notified-at
  columns are written only by the job and cleared only by a new clock or a
  reopen.
- Tests: `tests/integration/sla_episode_test.go` (status set outside the job,
  reopen, two replicas, timeline rows per tenant, warning from the clock start,
  restart once per reopen, pentest clock).

## Upgrade

Migration `finding_sla_episode` adds the three columns and backfills `sla_started_at`
(`last_reopened_at`, else `first_detected_at`); findings already `warning` or
`overdue` count as announced, so a deploy sends nothing. `findings_sla_breach_due_index` creates the
partial index concurrently and `drop_findings_sla_overdue_index` drops `idx_findings_sla_overdue`,
which filtered on retired values and served no query.
