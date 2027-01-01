# Database Implementation Notes

This document contains important notes about database schema design decisions and implementation details that developers should be aware of.

## Assets Table

### finding_count - Dynamically Calculated Field

**IMPORTANT:** `finding_count` is NOT a column in the `assets` table. It is calculated dynamically via a subquery when reading assets.

**Location:** `internal/infra/postgres/asset_repository.go` - `selectQuery()` function

```sql
SELECT
    a.id, a.tenant_id, ...
    COALESCE((SELECT COUNT(*) FROM findings f WHERE f.asset_id = a.id), 0) as finding_count,
    ...
FROM assets a
```

**Why this design?**
- Ensures finding count is always accurate and up-to-date
- No need to maintain synchronization between findings and assets tables
- Avoids potential data inconsistency issues

**Implications:**
1. The `Asset` entity has a `findingCount` field in memory (for domain logic)
2. Calling `asset.UpdateFindingCount()` only updates the in-memory value
3. The `Update()` repository method does NOT persist `findingCount` to the database
4. When you read an asset, the finding count is always fresh from the database

**Which findings count:** only open findings (`vulnerability.OpenStatusSQL`)
on the default branch. The risk score uses the same counts.

**The index behind the counts:** `idx_findings_asset_open_cover` holds the open
findings of an asset (`status` open, not `branch_only`) with every column the
asset list, the asset figures and the attack-path graph count by. They read
that index and not the `findings` table. When one of these counts reads
another column of `findings`, add it to the `INCLUDE` list in a new migration;
`TestOpenFindingCountsPerAssetReadNoFindings_DB` fails otherwise.

An index alone answers only for pages a vacuum has marked, so autovacuum of
`findings` starts after 2% of its rows changed instead of PostgreSQL's 20%
(statistics: 2% instead of 10%). The options are on the table; an
administrator can set others with `ALTER TABLE findings SET (...)`.

### risk_score, risk_scored_at and asset_risk_queue

`risk_score` is stored, and kept fresh by AFTER triggers on `findings`,
`assets`, `business_unit_assets`, `business_service_assets`,
`business_units` and `business_services` that queue the asset in
`asset_risk_queue` (functions `asset_risk_enqueue_from_rows`,
`asset_risk_enqueue_new_assets`, `asset_risk_enqueue_finding_update`,
`asset_risk_enqueue_asset_row`, `asset_risk_enqueue_business_unit`,
`asset_risk_enqueue_business_service`). The `asset-risk-score` worker
rescores queued assets; `risk_scored_at` is when the stored score was last
computed (NULL = never scored). Never write `risk_score` from a new code path
expecting it to stick: the next rescore replaces it. See
[asset-risk-score.md](asset-risk-score.md).

**Related code:**
- `pkg/domain/asset/entity.go` - `UpdateFindingCount()` method (in-memory only)
- `pkg/domain/asset/entity.go` - `CalculateRiskScore()` uses findingCount for risk calculation
- `internal/infra/postgres/asset_repository.go` - `selectQuery()` calculates it dynamically

### parse_asset_ip and idx_assets_ip_addr

`parse_asset_ip(name text) RETURNS inet` (IMMUTABLE) is the name of an
`ip_address` asset as one full-mask address, or NULL when the name is not a
bare address (a range, a host name, an address with a zone). The partial
index `idx_assets_ip_addr ON assets (tenant_id, parse_asset_ip(name)) WHERE
asset_type = 'ip_address'` serves the search box's exact address lookups.

The range filters (`ip` on assets, `asset_ip` on findings, `in_cidr` and
smart group rules) read `asset_ip_addresses`, every address an asset has
(its name, and the recorded addresses of hosts and network devices), through
`idx_asset_ip_addresses_range (tenant_id, addr)`: a range compiles to

```sql
x.tenant_id = $1
  AND x.addr BETWEEN host(network($2::inet))::inet AND host(broadcast($2::inet))::inet
```

one btree range scan per value, exact because every stored address has a
full mask (`asset.AssetIDsInRangesSQL`, [asset-addresses.md](asset-addresses.md)).

### Repository Identifier Normalization

When assets are created from sensors (e.g., semgrep), the identifier format may differ from SCM imports:

| Source | Identifier Format | Example |
|--------|------------------|---------|
| Sensor (semgrep) | `github.com-org/repo` | `github.com-openctem/openctemio/sdk` |
| SCM Import | `org/repo` | `openctemio/sdk` |

**Normalization logic:** `internal/app/asset/service.go` - `findMatchingRepositoryAsset()` / `updateExistingRepositoryAsset()`

The system handles this by:
1. Detecting provider from prefix (e.g., `github.com-` → GitHub)
2. Extracting the path after the prefix
3. Using multiple matching strategies to find existing assets

### Provider Detection

Provider is detected from asset identifier patterns:

| Pattern | Provider |
|---------|----------|
| `github.com-*` or `github.com/*` | GitHub |
| `gitlab.com-*` or `gitlab.com/*` | GitLab |
| `bitbucket.org-*` | Bitbucket |
| `dev.azure.com-*` | Azure DevOps |
| `arn:aws:*` | AWS |
| `/subscriptions/*` | Azure |
| `projects/*` | GCP |

---

## Findings Table

### sensor_id - Traceability Field

- References `sensors(id)` with `ON DELETE SET NULL`
- Tracks which sensor last submitted the finding (the upsert overwrites it; see
  [ADR-004](decisions/004-finding-provenance.md))
- NULL for manual and imported findings

### source - Finding Source Type

Valid values (constraint `chk_findings_source`): `sast`, `dast`, `sca`,
`secret`, `iac`, `container`, `cspm`, `easm`, `va`, `rasp`, `waf`, `siem`,
`manual`, `pentest`, `bug_bounty`, `red_team`, `audit`, `incident`,
`external`, `threat_intel`, `vendor`, `sarif`, and the legacy alias `sca_tool`.
`source` is the **technique**, not the channel (see
[ADR-004](decisions/004-finding-provenance.md)).

A person owns the findings of `manual`, `pentest`, `bug_bounty`, `red_team`,
`audit` and `incident` (`FindingSource.IsPersonOwned`,
`vulnerability.PersonOwnedSourcesSQL`): no scan, coverage claim, source
retirement, suppression rule or VEX statement closes them.

---

### acceptance_expires_at - End of a Risk Acceptance

Set with the `accepted` status by the approval flow and by accepted-risk
suppression rules; read by the CI gate. Trigger function
`clear_finding_acceptance_expiry()` (trigger
`trg_findings_clear_acceptance_expiry`, `BEFORE INSERT OR UPDATE`) empties it
on any row whose status is not `accepted`; `default_finding_acceptance_end()`
(trigger `trg_findings_default_acceptance_end`) fills it with the default
length, capped by priority, on an `accepted` row written without one. See
[finding-status-lifecycle.md](finding-status-lifecycle.md#risk-acceptance-end).

### sub_status_id - Organization Sub-Status

An organization's label for the finding inside its canonical status
(`lifecycle_sub_statuses`, [RFC-110](../rfcs/RFC-110-tenant-lifecycles.md)).
The composite foreign key `fk_findings_sub_status` on
`(tenant_id, sub_status_id, status)` guarantees it belongs to the finding's own
tenant and current status. Trigger function `findings_settle_sub_status()`
(trigger `trg_findings_sub_status_settle`, `BEFORE INSERT OR UPDATE`, named to
run after the triggers that change the status or the closure reason) drops it
to NULL (the default label) when the status changes without a new choice, or
when the closure reason no longer matches the one the sub-status is bound to;
an explicit mismatching choice is refused. Metrics never read it
(`TestMetricQueriesNeverReadSubStatus`).

Catalog functions: `lifecycle_sub_status_category_guard()` (trigger
`trg_lifecycle_sub_statuses_category`) refuses a change of a sub-status's
tenant, kind, canonical status, closure reason or key;
`lifecycle_scheme_version_guard()` (trigger
`trg_lifecycle_scheme_versions_immutable`) keeps a published or superseded
lifecycle version unchanged.

### row_version - Optimistic Concurrency

Trigger function `findings_bump_row_version()` (trigger
`trg_findings_row_version`, `BEFORE UPDATE`, migration 003113) adds one to
`row_version` on every update of the row, whichever writer runs it. The
full-row write (`FindingRepository.Update`) carries
`AND row_version = <version read>` and is refused with a conflict when the row
moved on. See [finding-row-version.md](finding-row-version.md).

### scope_targets.row_version, scope_exclusions.row_version

A save of a scope entry or exclusion carries `AND row_version = <version read>`
and is refused with 409 `SCOPE_ENTRY_CHANGED` when the row moved on. The save
raises the version itself; trigger function `scope_bump_row_version(...)`
(triggers `trg_scope_targets_row_version`, `trg_scope_exclusions_row_version`,
`BEFORE UPDATE`) raises it for every other writer that changes a column. Its
arguments name the columns that do not count: `updated_at` and what the platform
notes for itself (`approval_reminded_at`, `attestation_requested_at`). See
[the specification](../specs/scope-concurrent-change.md).

## Finding decision review functions

- `finding_severity_rank(sev text) RETURNS integer` - severity order (critical 4 ... else 0) for comparisons in triggers.
- `flag_single_person_decision_review(p_tenant uuid, p_finding uuid, p_status text, p_change text, p_evidence jsonb) RETURNS void` -
  raises the `material_change_single_person` review flag (`finding_decision_reviews`) and a `decision_review`
  timeline entry on a false positive or accepted risk (`p_status`) whose latest approved decision of that status was one person's (`single_person` or
  `self_approved`). Called by the triggers `trg_findings_single_person_fp_review` (severity raised, KEV added)
  and `trg_finding_evidence_single_person_fp_review` (new evidence). See
  [finding status lifecycle](finding-status-lifecycle.md#approval-levels-false-positive-and-risk-acceptance).

## Dashboard fact functions

Migration `002916_dashboard_fact_tables`; see [dashboards.md](dashboards.md#fact-layer).

- `dash_recompute_asset(p_tenant uuid, p_asset uuid) RETURNS integer` - recomputes F1 (`dash_asset_state`),
  F2 (`dash_asset_day`) and F3 (`dash_asset_rank`) of one asset from its findings, writing only differences;
  returns the fact rows changed. The all-zero asset id means findings without an asset.
- `dash_rebuild_tenant_batch(p_tenant uuid, p_after uuid, p_limit integer) RETURNS uuid` - one step of a
  tenant rebuild; NULL after the final step. Go: `DashboardFactsRepository.RebuildTenant`.
- `dash_mark_aged_assets(p_tenant uuid, p_since timestamptz, p_until timestamptz) RETURNS integer` - marks
  assets whose open findings crossed an age band.
- `dash_asset_day_ensure_partitions(from_month date, months integer) RETURNS integer` - creates F2 monthly
  partitions.
- Helpers shared by recompute and reads: `dash_finding_lens(text)`, `dash_sla_state(text)`,
  `dash_age_band(text, timestamptz)`, `dash_fix_hours_bucket(double precision)`, `dash_history_start()`.
- Trigger functions: `dash_mark_from_finding_rows`, `dash_mark_from_finding_update`, `dash_mark_from_asset_rows`,
  `dash_mark_asset_update`, `dash_mark_from_member_rows`, and `dash_mark_asset(uuid, uuid, smallint)`.
- Facts maintainer (migration `dashboard_facts_maintainer`, docs/architecture/dashboards.md "Facts maintainer"):
  - `dash_process_dirty(p_tenant uuid, p_limit integer, p_lane integer, p_lanes integer, p_soft interval) RETURNS
    TABLE (claimed, assets, recomputed, changed, oldest_marked_at, more)` - claims up to `p_limit` dirty rows of one
    lane of the tenant (`FOR UPDATE SKIP LOCKED`), recomputes assets whose ORed reasons include 1 or 16, starts no
    asset after `p_soft` (`more`), deletes exactly the claimed rows of the assets done; one transaction. The form
    with the first two arguments is the only lane without a stop.
  - `dash_reconcile_asset(p_tenant uuid, p_asset uuid) RETURNS integer` - recomputes one asset and returns the fact
    rows corrected without a pending mark or an unmarked age-band crossing (drift).
  - `dash_fact_run_step(p_tenant uuid, p_limit integer) RETURNS TABLE (done, run_kind, step_drift)` - one resumable
    step of a full run started by setting `dash_fact_status.run_kind`; Go: `DashboardFactsRepository.StartRun`,
    `RunStep`.
  - `dash_asset_day_maintain() RETURNS TABLE (created, dropped, moved)` - `SECURITY DEFINER`, no input: creates the
    next 24 monthly partitions of `dash_asset_day`, drops those ending before `dash_history_start()`; not executable
    by `PUBLIC`.

## Statistics during an import

The first large import on a new installation used to get slower with every batch. While `findings` is small, two
indexes look equally cheap for the foreign key check of a stored row (`id = $1 AND tenant_id = $2`): the one on
`(id, tenant_id)` and one that starts with `tenant_id`. With the second, every stored finding reads all findings of the
organization, and each connection keeps its plan while the table grows. Autovacuum brings new statistics, but looks
only once a minute.

`refresh_growing_table_stats()` (migration of the same name) runs `ANALYZE` on `findings` when it has grown fourfold
since its last statistics and is between 256 KB and 32 MB, about 500 to 60,000 findings. New statistics make every
connection plan again. `FindingRepository.CreateBatchWithResult` calls it once per 250 stored findings, in a
transaction of its own with a statement limit of 3 s. One import at a time refreshes; another skips it, and so does one
that would wait more than 200 ms for the table. A failure is logged and never fails the import.

The same call refreshes a table that is recorded with 0 rows while its file is at least 256 KB, whatever its size
(migration `growing_stats_recorded_as_empty`, [spec](../specs/import-statistics-empty-table.md)): what remains after most
findings were deleted. It does so at most once a minute, or sooner when 5,000 rows were written since. Over 32 MB it
takes a small sample first and the usual one only when the small one sees no rows. Both rules also cover the dashboard's
queue `dash_dirty_assets`, which is emptied all the time. The function refuses a transaction that has written something
(`in_transaction`), because `ANALYZE` keeps its lock until the transaction ends.

It is `SECURITY DEFINER` without input and with a fixed list of tables, because the API's role does not own them
([database-roles.md](../deployment/database-roles.md)). Add a table to the list only after measuring that its imports
slow down the same way. `TestFirstImportReadsTheSamePerBatch_DB` counts the index entries read per batch.

| First import on an empty installation, 500 findings a batch | Before | After |
|---|---|---|
| 20,000 findings, one worker, 3 rounds | 32.9, 25.3, 52.0 s | 25.1, 22.1, 27.4 s |
| 20,000 findings, four workers, 3 rounds | 11.8, 12.1, 45.0 s | 7.4, 7.3, 8.5 s |
| 100,000 findings, one worker | 158.8 s | 134.8 s |
| 100,000 findings, four workers | 59.4 s | 41.8 s |

Measured in turns on a busy shared machine. The time before the change varies a lot, probably with how soon autovacuum
wakes after the import starts. With four workers the gain is larger than the check above explains; the second cause is
not identified.

## Campaign conversion functions

Migration `remediation_campaigns_hold_tasks` (docs/architecture/remediation-campaigns.md, "Conversion"):

- `remediation_campaign_filter_parse(p_filter jsonb) RETURNS (ok, scoped, fix_key, severities, sources, cve_ids,
  finding_ids, asset_id, tool_name, search_pattern)` - a legacy campaign `finding_filter` parsed as the API parsed
  it: `ok` = it parses, `scoped` = it tracks findings (a fix key, a CVE, a finding id, an asset or a tool).
- `remediation_campaigns_to_tasks(p_report_unchanged boolean) RETURNS integer` - turns the open findings each
  running campaign tracks into tasks of the campaign (one finding, one campaign; findings already in a task stay),
  writes the audit rows, task and finding timeline entries and owner notices, and returns how many campaigns it
  reported. Idempotent. Not called by Go: the migration runs it, the contract step runs it once more and drops both
  functions.

## Emerging-threat alert queue functions

Migration `threat_alert_reconcile`; see [emerging-threat-alerts.md](emerging-threat-alerts.md#keeping-alerts-current).

- `threat_alert_queue_from_finding_insert()` and `threat_alert_queue_from_finding_update()` - statement trigger
  functions over the findings transition tables (`trg_findings_threat_alert_queue_insert`, `AFTER INSERT`;
  `trg_findings_threat_alert_queue`, `AFTER UPDATE`, rows whose status changed): queue the organization's alert of
  the finding's CVE, and on an update also the alerts that hold the finding, in `threat_alert_queue` (one
  `INSERT ... ON CONFLICT DO NOTHING` per statement, keys in order). Go: the planner dequeues them
  (`ThreatAlertRepository.Dequeue`).
- `threat_alert_queue_for_asset()` - trigger function (`trg_assets_threat_alert_queue`, `AFTER UPDATE OF status`
  when it changes; `trg_assets_threat_alert_queue_delete`, `BEFORE DELETE`, while the alert's asset rows still
  exist): queues the alerts that hold the asset.
- `threat_alert_tenant_state.reconciled_at` - when the planner last queued every open alert of the organization
  (`ThreatAlertRepository.ReconcileDue`, every six hours).

## Agent work function

Migration `agent_work`; see [the spec](../specs/agent-work.md).

- `end_ai_agent_work_of_connection()` - trigger function (`trigger_end_ai_agent_work_of_connection` on `mcp_oauth_grants`,
  `AFTER UPDATE OF revoked_at`, only when a grant is revoked): when no live grant of the same person and application is
  left, ends its open rows of `ai_run_handoffs` and their `ai_runs`, and drops the agreement in `mcp_connection_work`
  after a disconnect by a person or the end of a membership. It takes the advisory lock of giving work
  (`agent-work:<tenant>:<user>:<client>`; Go: `lockAIAgentWorkOf`), so nothing is given to a connection that is ending.

## AI result functions

Migration `finding_ai_results`; see [the spec](../specs/ai-acts.md#what-an-ai-concluded). Each ends the current rows of
`finding_ai_results` of a finding (`ended_at`, `ended_why`) in the transaction of the change; none changes a finding. A finding
has at most one row that has not ended (`ux_finding_ai_results_current`); Go decides which one under an advisory lock of the
finding (`vulnerability.SettleAIResult`).

- `end_finding_ai_results(tenant, finding, why)` - does the update for the others.
- `end_ai_results_of_changed_finding()` - `trg_findings_end_ai_results`, when severity, excerpt or status changed: `severity_changed`,
  `evidence_changed`, `reopened`, `fix_reported`. Other moves of the status end nothing. A change of status by a person (no
  `openctem.via_label` and no `openctem.transition`) also clears `disputes` on the finding's rows.
- `end_ai_results_of_changed_version()` - `trg_findings_version_end_ai_results`, when `metadata->'version_match'` has another
  `version`, `range` or `confirmed_by`: `evidence_changed`.
- `end_ai_results_of_new_evidence()` - `trg_finding_evidence_end_ai_results`, a detection by a rule or of a kind the finding did not have.
- `end_ai_results_of_rechecked_finding()` - `trg_finding_retests_end_ai_results`, a retest that gave an answer.
- `end_ai_results_of_comment()` - `trg_finding_comments_end_ai_results`, a comment with no application label. A transaction that sets
  `openctem.keeps_ai_results` to `on` is left alone: the reason of a judgement (Go: `insertFindingCommentTx`).
- `end_ai_result_of_changed_comment()` - `trg_finding_comments_edit_ai_result` and `trg_finding_comments_delete_ai_result`: the comment
  that is the reason was edited (`person_wrote`) or deleted (`withdrawn`).

A merge moves rows from one finding to another, which these triggers do not see: `settleAIResults` in Go ends what it makes old.

## Limit functions

- `keep_previous_tenant_limit()`: trigger before an insert or update of
  `tenant_limits`. When a limit with an end date replaces one without, it copies
  the replaced limit into `previous_*` of the same row; without an end date it
  empties them. `previous_state` is NULL only for a temporary limit stored
  before the trigger existed ([limits](limits.md#temporary-limits)).

## Best Practices

1. **Never add a `finding_count` column** - Keep it calculated dynamically
2. **Use `CalculateRiskScore()`** after modifying data that affects risk (criticality, findings, etc.)
3. **Check the repository matching in `internal/app/asset/service.go`** when adding new SCM provider support
4. **Update migration constraints** when adding new finding source types
6. **Document new DB functions** - Add to this file when creating new PostgreSQL functions in migrations
