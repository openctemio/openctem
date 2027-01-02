# CTEM program metrics

**Status: SHIPPED.** Endpoint: `GET /api/v1/dashboard/program-metrics?days=N`
(`dashboard:read`; `days` 1–365, default 90). Shown on
**Insights → Program Health** in the UI.

These are the program KPIs ctem.org asks a CTEM program to report, restricted to
the ones the platform can compute honestly from data it already stores. The
code that defines them is the source of truth:

| Where | What |
|---|---|
| `internal/app/module/dashboard.go` | `ProgramMetrics`, `DurationMetric`, `OwnerAcceptanceMetric`, `CycleCompletionMetric`, `ControlCoverageMetric`: the written definitions |
| `internal/infra/postgres/dashboard_program_metrics.go` | The SQL |
| `internal/infra/postgres/dashboard_program_metrics_db_test.go` | Fixtures with known answers, tenant-leak checks, and the empty-tenant case |

## Rules every metric follows

- **Tenant-scoped on every table it reads**, not only the driving one. Each DB
  test seeds a second tenant whose data would change the answer if it leaked.
- **`null` means "not measurable"**: there was no qualifying sample in the
  window. Clients render it as "—". An empty sample is never reported as 0 or
  100%. (An earlier wrong ~100% SLA figure came from exactly that
  kind of default.)
- Each figure comes with its sample size, so a mean over 2 items is not
  mistaken for a trend.

## The metrics

### 1. MTTD: new internet-facing assets (`mttd_internet_facing`)

- **Population:** non-archived assets first seen in the window that are
  internet-facing now (`exposure = 'public'` or `is_internet_accessible`).
- **Start:** `assets.first_seen`.
- **Stop:** the earliest signal that the asset was known to be internet-facing
  or exposed:
  - `assets.exposure_changed_at`, when the exposure is `public`;
  - `asset_state_history` rows of type `exposure_changed` or
    `internet_exposure_changed` whose new value is `public` or `true`;
  - the asset's first `exposure_events.first_seen_at`;
  - the asset's first `findings.first_detected_at`.
- A stop that falls before `first_seen` counts as 0 h (the asset was known to be
  internet-facing when it was discovered).
- An asset with no stop signal is **not** averaged. It is counted in
  `unmeasured`.
- **Caveat:** `exposure_changed_at` holds only the latest change. An asset that
  went public, then private, then public again is timed to the later change,
  unless an earlier history row, exposure event or finding exists.
- Before this shipped, `Asset.UpdateExposure` (the create, update and import
  path) never stamped `exposure_changed_at`. It stamps it now whenever the level
  changes, so operator classifications carry a timestamp.

### 2. MTTR: validated exposures only (`mttr_validated`)

- **Population:** findings with at least one `validation_evidence` row where
  `outcome = 'detected'`. That outcome means the validation re-check reproduced
  the exposure (RFC-011.2 `VerdictReproducible`, "still exploitable"). The
  finding must now be `resolved` or `verified`, with `resolved_at` in the
  window.
- **Start:** the first `detected` evidence `created_at`.
- **Stop:** `findings.resolved_at`.
- Excluded:
  - findings resolved before they were validated;
  - `false_positive` and `accepted`, and obsolete closures, because none of
    them is a remediation.

### 3. Owner acceptance rate (`owner_acceptance`)

- **Unit:** one `assigned` event in `finding_activities` in the window, carrying
  `changes.assignee_id`. Legacy `{}` rows carry no assignee and are skipped.
- **Response window:** from the assignment until the earliest of:
  - the finding's `sla_deadline`;
  - the next assign or unassign on that finding;
  - the finding's resolution.
- **Acted:** the assignee (`actor_type='user'`, `actor_id` = assignee) recorded
  at least one of these inside the response window:
  - `status_changed`, `triage_updated`, `severity_changed`;
  - `comment_added`, `remediation_updated`;
  - `resolved`, `verified`;
  - `false_positive_marked`, `duplicate_marked`;
  - `approval_requested`.
- **Classification:**

  | Class | Condition |
  |---|---|
  | accepted | acted within the window |
  | missed | did not act, and the SLA deadline passed with the assignee still responsible |
  | pending | did not act, and the SLA deadline is in the future (undecided, so left out of the rate) |
  | excluded | the finding has no SLA deadline; or it was assigned after the deadline had passed; or the assignee was reassigned, unassigned or pre-empted by a resolution before the deadline |

- `rate_pct = accepted / (accepted + missed) × 100`. It is `null` when nothing
  has been decided yet.

### 4. MTTV: time to validate priority exposures (`mttv`)

- **Population:** findings of priority class P0 or P1 whose
  `first_detected_at` is in the window, except `false_positive` and
  `duplicate`.
- **Start:** `findings.first_detected_at`.
- **Stop:** the first conclusive `validation_evidence` row of the finding:
  `outcome` `detected` (reproduced) or `not_detected` (not reproduced).
  `inconclusive`, `error` and `skipped` rows are not evidence.
- A stop before the start counts as 0 h (a re-detected finding validated
  earlier). Findings without conclusive evidence yet are counted in
  `unmeasured`, not averaged.

### 5. Time to assign an owner to new internet-facing assets (`time_to_owner_internet_facing`)

- **Population:** the MTTD population (section 1).
- **Start:** `assets.first_seen`.
- **Stop:** the earliest `asset_owners.assigned_at` of the asset (any
  ownership type, user or group).
- An owner assigned before `first_seen` counts as 0 h. Assets that still have
  no owner are counted in `unmeasured`: the "unknown owner" backlog.
- `asset_owners` has no tenant column; every owner row is reached through an
  asset id that is already filtered to the tenant.

### 6. Cycle completion rate (`cycle_completion`)

- **Population:** CTEM cycles whose `end_date` is in the window (from the
  window start to today, inclusive).
- **Classification:** `closed_on_time` (closed before the end of `end_date`,
  UTC), `closed_late` (closed after it) and `open` (not closed yet).
- `rate_pct = closed_on_time / due × 100`, `null` when no cycle is due.
- `mean_charter_completion_pct` is the mean of
  `charter_evaluation.completion_rate` (met / (met + unmet) success criteria,
  computed at close) over the closed cycles that have one and have assets;
  `null` when none has.

#### Per-cycle metrics (`ctem_cycle_metrics`)

Each closed cycle stores its own metrics over its active window
(`internal/infra/postgres/ctem_cycle_metrics_repository.go`); charter success
criteria and the maturity breakdown read them.

A cycle measures its own scope. Once it has a scope snapshot (taken at
activation: the assets of the charter's in-scope services, or every asset when
it names none), the finding metrics (`mttr_hours`, `findings_opened`,
`findings_resolved`, `p_class_churn`, `validation_coverage`, `p0_resolved`,
`p1_resolved`) count only findings on the snapshot's assets, so a cycle
cannot be credited with work outside it. `scope_assets` stores the
snapshot's size. A cycle without a snapshot still counts the whole
organization. `scope_drift_size` (new surface, outside any snapshot by
definition) and the risk snapshot metrics (`risk_before`, `risk_after`,
`p0_open_at_close`, `p1_open_at_close`: daily organization totals) stay
organization-wide.

The charter evaluation records what it was measured on (`measured_on`:
`cycle_scope` or `organization`). The Outcome tab says "Measured on the
assets of this cycle"; an evaluation stored before this rule has no
`measured_on`, reads "Measured on the whole organization", and keeps the
warning when the charter narrowed the scope. The Close confirmation says what
the criteria are measured on before the irreversible close. Stored metrics of
closed cycles are not rewritten; a later recompute of an old cycle uses the
new rule.

Cost: the snapshot filter is one hashed `IN` over `ctem_cycle_scope_snapshots`
(index on `cycle_id`); measured 44 ms against 26 ms unfiltered for the
resolved count over 200,000 findings and a 4,000-asset snapshot.

- `mttr_hours`, `findings_resolved`, `validation_coverage`, `p0_resolved` and
  `p1_resolved` count only **remediated** findings
  (`vulnerability.RemediatedSQL`): a false positive, an accepted risk or an
  obsolete closure is not a fix.
- `mttr_hours` runs from first detection (the earlier of `first_detected_at`
  and `created_at`) to `resolved_at`.
- `mttr_hours` and `validation_coverage` are left out when the cycle
  remediated nothing (no sample), never stored as 0. A charter criterion on
  them then reads `not_measurable`, the trend series carries `null` for that
  cycle, and the maturity components `mttr_trend` and `validation_coverage`
  are excluded (weight 0). Values stored before this rule are kept as they
  were.

#### Planned: frozen cycle figures and new cycle metrics (RFC-156)

Designed, not built ([RFC-156](../rfcs/RFC-156-cycle-close-comparison-and-report.md)).
Today a closed cycle's rows can still be rewritten by the lazy compute on
read, and `ctem_cycle_metrics` has no `tenant_id`. RFC-156 freezes the rows
at close (`ctem_cycles.metrics_frozen_at`), refreshes open cycles hourly,
adds `validated_count`, `validation_downgrade_pct`,
`validation_not_reproducible_pct`, `validation_to_ticket_median_hours`,
`new_p1_in_prior_scope` and `owner_coverage_pct`, a comparison read of 2 to 4
closed cycles and a cycle report.

### 7. Critical assets lacking a control (`control_coverage`)

A snapshot of the inventory now, not windowed. One row per control:

| `control` | Attribute | Asset types |
|---|---|---|
| `edr` | `has_edr` | `host`, `endpoint` |
| `mfa` | `has_mfa` | `cloud_account`, `identity` |
| `logging` | `has_logging` | `storage` |

- **Population:** non-archived assets of those types with criticality
  `critical` or flagged as a crown jewel.
- Each asset counts once: `covered` (attribute true), `lacking` (false) or
  `unknown` (not recorded, or not a boolean). Booleans and the strings
  `true`/`false`/`1`/`0`/`yes`/`no` are read.
- `gap_pct = (lacking + unknown) / total × 100`, `null` when `total` is 0.
  An unknown value counts as a gap: no source has reported the control, which
  is a blind spot, not proof of coverage.

### Not computed: time to break an attack path

The platform has no data for this, so it is not reported. Here is why:

- Attack paths and exposure chains are computed on demand from the current asset
  graph (`internal/app/attack/exposure_chains.go`) and never persisted.
- Neither asset exposure nor asset relationships keep a change history.

With no record of when a path opened or when one of its links was broken, any
"time to break" figure would be invented. To add it, the platform would first
have to snapshot the chains, for example with the risk-snapshot job, and then
measure how long each chain existed.

## Query plans

Checked with `EXPLAIN ANALYZE` on a throwaway database seeded with 100k assets,
400k findings, 120k activities, 20k validation evidence rows and 50k exposure
events across 5 tenants. Every query takes about 5–30 ms, and every lookup uses
an index (MTTV, time to owner, cycle completion and control coverage were
checked later on 50k assets and 200k findings in one tenant: under 25 ms):

| Metric | Driving scan | Per-row lookups |
|---|---|---|
| MTTD | `idx_assets_stale_check` ∪ `idx_assets_internet` | `idx_asset_state_history_asset_time`, `idx_exposure_events_asset`, `idx_findings_tenant_asset_status` |
| MTTR validated | `idx_validation_evidence_finding` (aggregated per finding) | `ux_findings_id_tenant` |
| Owner acceptance | `idx_finding_activities_tenant_created` ∧ `idx_finding_activities_type` | `idx_finding_activities_tenant_finding`, `idx_findings_tenant_id_pk` |
| MTTV | `idx_findings_first_detected` (window) | `idx_validation_evidence_finding` |
| Time to owner | as MTTD | `idx_asset_owners_asset` |
| Cycle completion | `idx_ctem_cycles_tenant` | none |
| Control coverage | `idx_assets_tenant_type_crit_status` ∪ `idx_assets_crown_jewel` | none |

The CTE that the aggregates read several times is marked `MATERIALIZED`.
Without it, Postgres inlined the CTE and repeated the correlated lookups once
for each aggregate, which cost 4–8 times as many index probes.

This change needs no migration.
