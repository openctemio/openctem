# Scoring versions and forward-only recompute

When a scoring model or the settings that feed it change, open findings and
their assets are recomputed **from that moment on**. Closed findings keep the
values they had when they were closed, and history is never rewritten.

Related: [asset risk score](asset-risk-score.md) (the asset model and its
queue), the finding priority classifier
(`internal/app/finding/priority_classification.go`) and the SLA applier
(`internal/app/sla/applier.go`).

## What is computed from a model or settings

| Value | Inputs from settings | Stored version |
|---|---|---|
| Asset `risk_score` | tenant risk scoring settings (preset, factors, bands) | `assets.risk_version` |
| Finding `priority_class` (P0 to P3) | priority rules, ownership floor (`risk_scoring.floor_unowned_at_p2`) | `findings.priority_version` |
| Finding `sla_deadline` | SLA policies (computed in the same pass as the priority) | `findings.priority_version` |

Business unit and asset group roll-ups follow the asset scores. Dashboard
KPIs are live queries over these columns. The CI gate uses severity, KEV and
EPSS only, so it does not depend on a scoring version.

## Versions

`scoring_changes` records every change:

- one **platform** row per model version (`tenant_id` NULL, `source =
  platform_model`), registered at start-up from the constants in
  `pkg/domain/scoring` (`RiskModelVersion`, `PriorityModelVersion`);
- one **tenant** row per change of the risk scoring settings, priority rules
  or SLA policies (`source = risk_settings | priority_rules | sla_policy | control_rule`).

Model history:

| Kind | Version | Change |
|---|---|---|
| finding priority | 1 | P0 to P3 classification |
| finding priority | 2 | Exploitation floor: a KEV or validated (reproduced) finding is at least P1 after controls and tenant rules; an AI triage verdict never changes the class; KEV no longer rewrites severity ([priority explainability](priority-explainability.md#platform-floors-priority-model-v2)) |
| finding priority | 3 | An asset that was reached from the internet counts as reachable, whatever its exposure says: the rule lists, filters and pages use ([spec](../specs/priority-reached-from-internet.md)) |

Bumping a constant needs no migration: the start-up registration records the
new platform row and every open finding is recomputed once, in the
background, through the durable queue (forward only, deadlines only tighten,
closed findings stay frozen).

The row id is the version. The current version of a tenant for a kind is the
newest platform or tenant row (`scoring_version(tenant, kind, model)`). A value
whose stored version is missing or older is **stale**.

- A value is stamped with the version read **before** it is computed, so a
  change that lands during a pass leaves an older stamp and the value is
  computed again. A stamp is never newer than the inputs it was computed with.
- During a rolling deploy, a process running an older model never stamps a
  version at or past a newer platform model row: `scoring_version` stops
  below it. The new model then recomputes the value.
- The asset worker reloads the tenant's risk scoring settings when the
  version is newer than its cached copy, so another replica's change does not
  wait for the cache TTL.

Bumping a model is a code change to the constant: the new row is registered
at start-up, every open finding (or live asset) becomes stale, and the
reconcile queues it. No migration is needed.

## Recording a change

Database triggers (migration `scoring_versions`) record a tenant change and
queue its scope in the same transaction, so no write path can forget it:

| Table | Change that counts | Kind | Queued |
|---|---|---|---|
| `priority_override_rules` | add or delete an active rule; change of class, conditions, active flag or (active) order. A rename does not count | `finding_priority` | assets of the tenant's open findings |
| `sla_policies` | add, delete, any day count, warning percent, default/active flag, asset | `finding_priority` | assets of the tenant's open findings |
| `tenants.settings.risk_scoring` | anything but `floor_unowned_at_p2` | `asset_risk` | every live asset of the tenant (`asset_risk_queue`) |
| `tenants.settings.risk_scoring` | `floor_unowned_at_p2` | `finding_priority` | assets of the tenant's open findings |

Rows of the system tenant (the shared default rules) change only with a
platform model.

## The finding-priority queue

`finding_priority_queue` holds one row per asset whose open findings need a
new priority and SLA deadline. It replaces an in-memory queue that lost its
work on restart and was per replica.

Rows are written by:

- triggers: a new open finding, a reopen, a severity or asset change, a
  change of a finding's CVE, catalog link, CVSS score, internet or network
  accessibility, exposure vector, data exposure risk or compliance impact (an
  open finding only; a write that leaves the value as it was queues nothing),
  an asset's criticality, exposure, internet flag, crown-jewel flag (or restore) or CIA impact
  ratings, an owner added to, removed from or moved between assets (any owner
  row; the worker re-reads owner presence, so the ownership floor follows at
  once), business unit and business service membership and criticality, and
  the settings triggers above. The columns the worker writes itself
  (`is_reachable`, `reachable_from_count`, EPSS, KEV and the SLA columns) are
  not watched. `PriorityContext` has a guard test that lists every input and
  what requeues it, so a new input without a trigger fails the build;
- producers: compensating control changes, attribution decisions and the
  threat-intel refresh (`ControlChangePublisher`).

The **finding-priority** worker (`internal/app/reclassify`, every 10 s) claims
up to 200 assets per claim, at most 50 of one tenant, so one tenant's large
backlog cannot starve the others. It claims again until no tenant has a full
share left, or the time to start assets is over; after a claim in which every
asset failed it waits for the next run. For each asset it lists the **open**
findings only, re-reads EPSS and KEV from the trusted catalogs (the KEV flag
follows the catalog both ways: a CVE that left it, or a finding whose CVE
changed, loses the flag; a failed lookup keeps the stored flag), classifies
them, recomputes the SLA deadline, writes the findings that changed and stamps
every computed finding with the version.

A run starts assets for 7.5 seconds, tenants taking turns, and always starts at
least one. Assets it did not start go back with the reason, the change and the
place they had. An asset that failed or was cut off goes back behind the others,
and a finished asset is not computed again.

Each page of 500 findings is stamped as soon as it is stored, with the version
read before the pass computed anything. A finding that could not be stored is not
stamped.

**A pass of a new platform model** goes on over several runs. It reads only the
findings the model has not ranked yet, and it stops after the page on which the
7.5 seconds end. The asset then goes to the back of the queue as unfinished work
(reason `model_rest`), not as an error, and the next run continues with what is
left, so an asset of any size finishes and holds up the other organizations for
no longer than small assets do. When the last page is ranked and an earlier run
had ranked some of the findings, the asset is queued once more for an ordinary
pass: an event between two runs also concerns the findings that were ranked
before it, and the asset has only one row in the queue. If the organization
changed its settings meanwhile, that pass belongs to the settings change.

**An ordinary pass** (an event, a settings change, the daily reconcile) reads
every open finding and starts again from the first when it is cut off. The asset
started last therefore has the run limit of ten minutes. While it runs, the
other recalculations on this server wait; the next run starts with the asset
that has waited longest. Ten minutes are the limit of what an ordinary pass can
finish: an asset that needs longer starts again on every run. A settings change
is the slowest case, because it stamps every finding again.

One server at a time recomputes an asset (a session advisory lock). An event
during a pass queues the asset again, and without the lock a second server could
compute the new inputs while the first still writes results of the old ones. A
server that finds the asset locked puts it back.

The summary of a new model counts a finding as checked when it is stamped, page
by page, so the counts are the same over one run or many, also when the process
stops between two pages. What a cut-off asset already changed is counted once:
the next run finds those findings unchanged. The summary waits until every
finding from before the model is ranked.

The open findings of an asset are read 500 at a time in id order, each page
starting behind the last finding read. The run itself changes classes, and
people close findings while it runs: with pages counted by row number both would
move unread findings onto pages already read, and those would keep their old
priority.

The **finding-priority-reconcile** controller (start-up, then daily, one
replica) queues every asset with a stale finding at once and every other asset
with an open finding ten minutes later, behind event-driven rows. It is the
safety net for inputs no trigger watches (attack-path reachability, the threat
model) and heals a pass that crashed after its claim: the claimed assets are
queued again when a process starts, and at the latest a day later.

Metrics: `openctem_finding_priority_queue_depth`,
`openctem_finding_priority_queue_oldest_seconds`,
`openctem_finding_priority_checked_total`,
`openctem_finding_priority_changed_total`.

## Forward only

- Open (and reopened) findings are recomputed from the change time.
- Closed findings (`resolved`, `false_positive`, `accepted`, `duplicate`) are
  never listed, classified, given a new deadline or stamped: their class,
  reason, deadline and SLA status stay as they were when they were closed, so
  closed-period metrics (P0 resolved in a period, MTTR per class, SLA met or
  missed) never change after the fact.
- A reopened finding is queued by the reopen trigger and recomputed with the
  current version.

## SLA on a priority change

The SLA applier (`internal/app/sla/applier.go`) computes a finding's first
deadline from detection: `first_detected_at + SLA(class)`. After that,
automatic recomputes only tighten:

| Change | Deadline |
|---|---|
| priority rises (rule, model, KEV, EPSS, asset context) | `min(old, now + SLA(new class))`: the new SLA counts from the change, never a deadline already in the past |
| a new priority model, the finding is older than it and has no deadline | `now + SLA(class)`, the known exploited cap from now too: the model never hands out a deadline that has passed |
| priority drops | kept; an overdue finding stays overdue |
| SLA policy shortened | `min(old, now + new days)` |
| SLA policy lengthened | kept; new findings use the new policy |
| finding closed | kept as it was when closed |
| analyst severity downgrade the approval policy allowed | `first_detected_at + SLA(new class)` when that is later: the one explicit extension, never counted from now ([severity override](finding-severity-override.md)) |

A tenant with no SLA policy gets the platform default windows. A policy that
cannot be read (a database error) is not "no policy": the computation fails
for that finding and the next pass retries, because a default deadline or KEV
cap written on a transient error would stick (deadlines only tighten).

### The default SLA policy

Making a policy the tenant default re-scores every open finding and, because
deadlines only tighten, cannot be undone. The rules that keep that from
happening by accident:

- A create never replaces the default. A tenant's first tenant-wide policy may
  become the default on create; after that, a new policy is not the default.
- Replacing the default is an explicit update with `is_default: true` (the
  console's "Make default" action, behind a confirmation). The old default is
  unset and the new one written in one transaction; a per-tenant advisory lock
  and `SELECT ... FOR UPDATE` on the old default serialise concurrent calls, and
  the partial unique index `uq_sla_policies_tenant_default` (one
  `is_default AND asset_id IS NULL` row per tenant) is the backstop. The change
  is audited with before/after and High severity.
- The default cannot be deactivated, un-defaulted or deleted (409
  `SLA_DEFAULT_POLICY_PROTECTED`), and only an active tenant-wide policy can be
  the default (CHECK `chk_sla_policies_default_active`). An inactive default
  never governs, with or without an asset.
- Create validates the same window order and 1..365 range as update, and the
  database checks the severity windows (`chk_sla_policies_severity_days`).

A deadline that moves later by itself would hide overdue work, so an
extension is an explicit decision (a regression or an expired acceptance
starts a new clock with its own `sla_restarted` entry), never a side effect.
The ingest upsert and the recompute writer (`SavePriorities`) apply the same
rule (`LEAST` of the stored and incoming deadline for an open finding).
`SavePriorities` writes the changed findings of a recompute page in one
statement (`UPDATE ... FROM (VALUES ...)`, up to 1,000 rows), not one
statement per finding.

The database enforces it for every writer: the BEFORE UPDATE trigger
`trg_findings_sla_deadline_guard` (migration `sla_deadline_guard`) keeps the stored deadline (and the SLA
status for it) when an update would move an open finding's deadline later
or clear it, so a writer holding an older copy of the row (a full-row
update, a recompute that read the row before a tightening) cannot extend it.
Only a transaction marked `SET LOCAL openctem.sla_restart = on` may move it
later: the regression restart (`FindingSLARestartRepository.RestartSLA`) and
the acceptance expiry, which start a new clock on purpose. The promotion of
a branch-only finding (its clock starts when a counting branch first sees
it) is recognised by `branch_only` going from true to false. Closed findings
and a first deadline are not guarded.

Every tightening of an open finding writes a `sla_deadline_tightened`
timeline entry (database trigger, whatever wrote the deadline) with both
deadlines, both classes and the reason (`priority_raised`,
`sla_policy_changed` or `kev_cap`).

### Known exploited deadline cap

A finding whose CVE is in CISA KEV is exploited in the wild, so the
organization's deadline for it is bounded whatever its class or severity.
Each SLA policy has `kev_cap_days` (default 14, 0 = off, 0..365; console:
Settings, SLA policies, "Known exploited (KEV) deadline cap"). The applier
takes `min(class deadline, start + cap)` for a KEV finding, with the same
start as the class window: first detection for a first deadline, now on a
recompute. So:

| Case | Deadline |
|---|---|
| new finding already in KEV | `first_detected_at + min(SLA(class), cap)` |
| KEV enrichment arrives later (KEV refresh, then the priority pass) | `min(old, now + cap)`: the pass that first sees the KEV flag is the first sighting |
| later passes, a longer cap, cap turned off | kept (tighten only) |
| informational finding under a policy with info days = 0 | no deadline: the cap tightens a deadline, it never creates one |
| analyst severity downgrade | never relaxed past `first_detected_at + cap` |

Why the priority path alone is not enough: the exploitation floor raises a
KEV finding to at least P1 (5 days by default), but P1 days are configurable
up to 365, the attribution cap holds an unconfirmed asset at P2 (15 days by
default, also configurable), and a manual priority override can set any
class. The cap bounds all of them with one setting.

A deadline the cap decided is marked (`findings.sla_kev_capped`), so the
finding says "Shortened because it is in CISA KEV". The flag follows the
deadline: the ingest upsert and `SavePriorities` keep it with the deadline
they keep, and the guard trigger keeps the old flag when it keeps the old
deadline. A new clock (regression restart, expired acceptance, a false
positive reopened by a material change) clears it; it counts the class
window, and the next priority pass applies the cap again.

A change to the cap is audited with the policy (before/after); a longer cap
or turning it off is High severity.

## Preview before apply

Saving risk scoring settings in the console opens a review first:
`POST /tenants/{tenant}/settings/risk-scoring/preview` (team admin,
`settings:write`) runs a dry run over **every** live asset of the
organization with the same engine and inputs the asset-risk-score worker uses
after the change, and nothing is written. Assets are read in id order, 500
at a time (`asset.ForEachPage`, keyset paging), so the counts cover every
asset however large the organization is:

- assets: total, how many scores change (up, down), band moves (from, to,
  count) and the 50 largest changes. Counts cover the whole organization; an
  asset outside the caller's data scope (a private program's asset) is
  counted but never named;
- when `floor_unowned_at_p2` changes, open findings: class moves, deadlines
  that would move earlier (`min(old, now + SLA)`), findings with a linked
  ticket, and manual overrides that keep their class. Closed findings are not
  counted (they never change).

Because it reads the whole organization, the preview is rate limited per
tenant: 6 per minute (token bucket per API replica), then `429` with
`Retry-After` (`internal/infra/http/handler/scoring_preview_limit.go`).

Applying is the existing `PATCH /tenants/{tenant}/settings/risk-scoring`
(section compare-and-swap with `If-Match`), which now also requires **step-up**
re-authentication. It is audited with the before/after diff and the new
`scoring_version`. It does not recompute in the request: the settings trigger
records the change and queues the work, and the response says
`"recompute": "queued"`. The manual "Recalculate" action queues every asset
too (`assets_queued`) instead of rescoring in the request.

Priority rules keep their own dry run (`POST /priority-rules/dry-run`).

## Counted before the upgrade

`openctem-migrate up` says what a new priority model will do before it changes
anything: how many open findings move from which class to which, in how many
organizations, how many deadlines move earlier and how many findings get their
first one. The count reads only, on the schema of the release before, names
nobody and stops after 30 seconds; when it cannot count it says so and the
upgrade goes on. On a database older than a table the count reads it says that
there is nothing to check beforehand and asks nothing of it. It is silent on a
new installation and once the model runs.
Findings whose class comes from an organization's rule are reported apart. The
query is `cmd/openctem-migrate/priority_model_3.sql`; the next model replaces
or removes it (a test refuses to forget it).

After the upgrade, Settings, Risk scoring shows an administrator what the model
did (`GET /organization/settings/risk-scoring/last-model-change`,
`settings:read`): the counts of `scoring_change_impacts` and the assets behind
it, most urgent first, then most findings: the first five, and a link to the
asset list with the same condition for all of them.
It is the last section of the page; the summary of a new model says so. The
number of new P0 links to the list of these findings. The counts are the
organization's; assets outside the reader's data scope are neither named nor
counted, and `limited` tells the page to say that to such a reader.

The findings list shows a new class at once. A dashboard shows its stored
snapshot until its next scheduled refresh (an hour by default; dashboards.md,
"Snapshots and refresh"), so it can show the old classes until then. The end of
the ranking does not ask for a refresh: "Refresh now" does, per dashboard and
within its budget, and a manual or paused dashboard needs it.

## History

Snapshots, trends, MTTR and SLA compliance of past periods are history: they
are never recomputed when a model or settings change.

- `risk_snapshots.risk_version` / `priority_version` record the oldest
  version among the asset scores and open-finding priorities the day's numbers
  came from (NULL = before versions).
- `GET /dashboard/risk-trend` returns, on each point, its versions and the
  scoring changes that took effect there (`scoring_changes`: date, kind,
  source, summary; a day without a snapshot moves the marker to the next
  point). The tenant's own changes and platform model versions are listed,
  never another tenant's.
- The dashboard's priority charts draw a dashed line at each change and say
  "Scoring changed on <date> (<what>): values before and after are not
  directly comparable", so a step is not read as a change in risk.

## No alert storms

A recompute caused by a scoring change (a queue row with a
`scoring_change_id`: the settings triggers, and the reconcile for findings
whose version is stale, such as after a new platform model) does not send one
`finding_priority_escalated` notification per finding. The classification
and its audit entry are unchanged; only the per-finding event is held back.
After a change of the organization's own settings a move **into P0** is the
exception: it still sends its own event (the priority flood guard bounds
them); the summary counts it too. A new platform model has no exception: 200
new P0 are one critical summary per organization. A P1 move has no separate
escalation setting today, so it is in the summary only.
The worker adds the pass's counts to `scoring_change_impacts` (per tenant and
change: findings checked, changed, raised, raised to P0, lowered, deadlines
moved earlier) and, once no asset of that change is left in the tenant's
queue, sends **one** `scoring_change_applied` notification: "Scoring changed
(<what>): N findings changed priority", or "N findings became P0" when there
are any, with the counts in the body and the metadata. The findings that became
P0 are stored with the counts (`scoring_change_p0_findings`), and the message
links to exactly them (list filter `p0_by_scoring_change`, inside the reader's
organization and data scope, whatever their state is by then; a finding merge
moves an entry to the finding that survives). Its severity follows the most urgent movement (critical when a
finding became P0, high when one rose or a deadline moved earlier), so the
channel's severity filter still applies; the event is on by default and
migration `scoring_change_impacts` turns it on for every channel that already
receives priority escalations. A change that moved nothing sends nothing.
The summary's outbox row is written in the same transaction that marks the
summary notified (`ClaimDrainedSummaries`, one savepoint per summary, rows
locked with `FOR UPDATE SKIP LOCKED`): an enqueue that fails leaves it
pending and the next pass sends it, so a failure never loses a summary.

For a new priority model the summary waits for every finding, not only for the
queue: an asset that waited for another reason, or that another worker holds,
belongs to the change as long as it has an open finding from before the model
that the model has not ranked (`Claim` marks it). When a finding cannot be
ranked, the summary goes out an hour after the last count. A later pass opens
it again only when it moved something.

A change sends an organization at most two summaries (`MaxSummaries`): the
first, and one with the new totals when more moved after it. The second closes
the change: `Claim` takes it off the assets that are still queued for it, so a
finding that becomes P0 from then on sends its own message, within the flood
guard. A finding that is never ranked therefore cannot hold messages back. Due
dates of a new model keep counting from the day of the change.

Recomputes for other reasons (new findings, intel, asset context, controls)
keep their per-finding events and the priority flood guard.

Ticket priority: Jira's priority follows the finding's severity, set when the
ticket is created, so a scoring change updates no ticket and creates none.
If ticket priority ever follows the priority class, it must be a batched
field update under the same summary, never new tickets.

## Intel updates

After the daily EPSS and KEV refresh, the threat-intel controller queues
only the assets of **open** findings whose intel moved in a way a model can
see, never a whole tenant (`ScoringRepository.EnqueueIntelChanges`):

- EPSS: the catalog score, compared with the score stored on the finding,
  crossed a threshold the classifier uses (0.01, 0.1, 0.5) or one of the
  tenant's own active priority rules uses (`epss_score` conditions). Daily
  decimal drift that crosses nothing queues nothing, and another tenant's
  rule thresholds never queue this tenant's findings;
- KEV: the CVE entered or left the catalog (compared with `is_in_kev`);
- feed exploitation: the CISA SSVC exploitation value of the CVE
  (`vuln_ssvc.exploitation`) differs from the one stored on the finding
  (`exploit_feed`): a new value, a changed one, or one CISA dropped. Only the
  value is compared, never the publisher's date, so a re-dated unchanged
  value queues nothing. This statement runs tenant by tenant
  (see "Feed exploitation evidence").

The worker's pass re-reads both catalogs and stores the new values on the
finding, so the next refresh with the same feeds queues nothing. The KEV
escalation that raises severity queues its asset through the severity
trigger. Closed findings are never queued.

The thresholds only decide what is **recomputed**. After the queueing, the
controller writes the catalog EPSS score onto every open finding whose
CVE's score changed (`ScoringRepository.RefreshFindingEPSS`; the percentile
is not compared or copied, because it moves for almost every CVE on every
feed and would rewrite nearly every open finding daily; a finding's stored
percentile is the rank in force when its score last moved or it was scored):
a plain column update, tenant by tenant, in batches of 2000, rows held by
another writer skipped until the next run. Readers of the stored score that
use their own threshold, such as the CI gate's `epss_threshold`, therefore
judge today's score (0.2 -> 0.4 fails a gate at 0.3 although it crosses no
model threshold). The refresh runs only after a successful queueing, because
the crossings are found by comparing the stored score with the catalog.
Closed findings keep the values they had when closed.

## Feed exploitation evidence

The vulnerability feed's exploitation value for a finding's CVE is a third
intel input next to EPSS and KEV. Today it is the CISA SSVC "Exploitation"
decision point (the `ssvc` stream, [intelligence-feeds.md](intelligence-feeds.md)):

| Value | Meaning | Effect on the priority class |
|---|---|---|
| `active` | exploited in the wild | the same treatment as CISA KEV: P0 when reachable or on a crown jewel, P1 when reachability is unknown, the exploitation floor (at least P1), and a compensating control never takes it below P1 |
| `poc` | public proof-of-concept exploit | raises a P3 or P2 class one level (`applyFeedPoCBump`); never into P0, no effect when the CVE is exploited in the wild |
| `none` | no known exploitation | none |

- **Kept apart, both shown.** The value is stored on the finding in
  `exploit_feed`, with its source (`exploit_feed_source = cisa_ssvc`) and the
  publisher's date when it was first recorded (`exploit_feed_at`), separate
  from the scanner's own verdict `exploit_available`, which is never
  overwritten. The finding detail shows both, each with its source; the
  export carries both; the priority explanation lists the feed value. The
  scanner verdict is not a priority input (unchanged).
- **Reasons.** A KEV finding keeps exactly its KEV reason (no churn for
  findings already classified); a finding exploited only according to the
  feed reads "Exploited in the wild (CISA SSVC) and reachable ...", and a
  proof of concept adds "raised to P1: public proof-of-concept exploit
  (CISA SSVC)". The composite score's likelihood is 5 for `active` and at
  least 3 for `poc`.
- **Writes only on change.** The worker's pass reads the batch's CVEs through the
  vulnerability catalog reader (`vulncatalog.Reader.SSVC`, one query per
  1,000 CVEs), puts the value on the finding, and persists a
  finding only when its class, reason, enrichment or deadline moved
  (`classSnapshot` includes the feed value). An unchanged value keeps its
  stored date, so a re-dated CISA record never rewrites a row. A failed
  lookup keeps the stored value (never cleared on an error). Ingest
  classifies new findings with the value and writes it with the row; a
  re-sighting without a value keeps the stored one.
- **No notification storm on the first import.** The stream's first apply is
  the baseline (`vuln_ssvc_state.first_applied_at`; a copy held when this
  shipped counts as the baseline). A finding that gets its first value, one
  the baseline already had, changes class like a scoring change: no
  per-finding event, except a move into P0, which still sends its own event
  (bounded by the priority flood guard), as in "No alert storms". A value
  that is new or changed after the baseline sends the usual per-finding
  event.
- **No model version bump.** A finding without a feed value is classified
  exactly as before, so no whole-estate recompute is needed; the intel sweep
  queues only the findings whose stored value differs from the feed.
- **Left out on purpose.** The SLA known-exploited deadline cap stays KEV
  only (CISA SSVC carries no due date); tenant priority rules have no
  condition on the feed value yet; other exploit evidence sources (exploit
  databases, PoC repositories) are planned and would reuse these columns with
  their own source.

## Security

- Feed exploitation evidence: `vuln_ssvc` is global reference data keyed by
  the CVE id (natural key, no tenant column, filled only from the signed
  release); every query that reads or writes findings for it filters on the
  finding's `tenant_id`, and a queue row carries the finding's own tenant.
  Poisoning risk is bounded by the signed stream (only CISA ADP values) and
  the evidence shown with its source.
- Settings are a security control: they decide what is P0 and when work is
  overdue. Changes are made through the settings routes (team admin with
  `settings:write`) and every one leaves a `scoring_changes` row.
- Tenant isolation: queue rows carry `tenant_id` with a composite foreign key
  to the asset; `EnqueueAssets` joins on the tenant's assets, so another
  tenant's asset id is ignored; the worker loads and writes per tenant with
  tenant-scoped queries. Tenant `scoring_changes` rows cascade with the
  tenant; platform rows hold no tenant data.
- Abuse: repeated settings changes coalesce per asset (primary key) and the
  claim is tenant-fair.

## Shipped and planned

Shipped: versions, the durable queue, triggers, the worker and reconcile,
closed findings frozen; SLA deadlines that only tighten, with a timeline
entry; the whole-organization preview and the step-up apply; version stamps
on risk snapshots and markers on trend charts.

Shipped here: one summary notification per scoring change instead of one
per finding.

Shipped here: recompute scoped to the CVEs whose EPSS or KEV status changed.

Shipped here: CISA SSVC exploitation as a priority input, stored on the
finding beside the scanner verdict, with a quiet baseline.

Planned: the "why this priority / score" panels showing the version and
"changed on <date> because <change>".

## Key files

- `migrations/*_scoring_versions.up.sql`
- `pkg/domain/scoring/scoring.go`
- `internal/infra/postgres/scoring_repository.go`
- `internal/app/reclassify/reclassifier.go`, `queue.go`
- `internal/infra/controller/priority_reclassify.go`
- `internal/app/asset/risk_freshness.go` (risk version stamp)
- `internal/app/sla/applier.go`, `migrations/*_sla_deadline_tighten_only.up.sql`,
  `migrations/*_sla_kev_deadline_cap.up.sql`, `tests/integration/sla_kev_cap_test.go`
- `internal/app/asset/risk_preview.go`, `internal/app/finding/priority_preview.go`
- `internal/infra/controller/risk_snapshot.go`, `internal/infra/postgres/dashboard_repository.go` (trend markers)
- `web/src/features/organization/components/scoring-impact-dialog.tsx`
- `internal/app/finding/scoring_summary.go`, `migrations/*_scoring_change_impacts.up.sql`
- `pkg/domain/vulnerability/exploit_feed.go`, `internal/app/finding/exploit_feed.go`,
  `internal/infra/postgres/ssvc_lookup.go`, `internal/infra/postgres/finding_exploit_feed_columns.go`,
  `migrations/*_finding_exploit_feed.up.sql`, `internal/infra/postgres/scoring_feed_db_test.go`
- `tests/integration/scoring_versions_test.go`, `tests/integration/sla_tighten_only_test.go`,
  `tests/integration/scoring_preview_test.go`, `tests/integration/scoring_trend_test.go`,
  `tests/integration/scoring_summary_test.go`, `tests/integration/scoring_intel_test.go`
