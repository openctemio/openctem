# Dashboards

Who owns a dashboard and how its numbers are produced: the organization and
personal dashboard model, and the stored layer dashboards read from. The
widget registry, snapshots and the refresher build on both and are described
here as they ship.

| Part | Status |
|---|---|
| Ownership: organization and personal dashboards, `dashboards:org:view` / `dashboards:org:manage`, audiences, schedule fields | **Shipped** (migration `002930_dashboard_ownership`) |
| Fact layer: per-asset fact tables, dirty queue, change triggers, recompute and rebuild functions | **Shipped** (migration `002916_dashboard_fact_tables`) |
| Facts maintainer: queue controller, full runs (first build, requested rebuild, nightly reconciliation with drift count), age bands, F2 partitions and retention, metrics and alerts, "Rebuild dashboard data" | **Shipped** (migration `002963_dashboard_facts_maintainer`) |
| Typed widget spec and metric catalog, server-side validation, `GET /me/dashboards/widget-catalog` | **Shipped** |
| Widget data endpoint reading the facts (personal: viewer scope; organization: whole organization), preview | **Shipped** |
| Snapshots, the refresher, Refresh now (migration `003260_dashboard_snapshots`) | **Shipped** |
| Widget kit (web): one frame with every widget state, visualizations over the result shapes, validated chart palettes | **Shipped** |
| Dashboard home on `/`: one renderer for stored dashboards, Organization / Mine switcher on the title, scope badge, freshness line, Refresh now, schedule in the actions menu | **Shipped** |

The typed widget endpoints read the facts, and `/` renders only stored
dashboards of typed widgets; the built-in CTEM and Classic views are removed.
The older dashboard endpoints (`/dashboard/*`) still aggregate `findings`
directly for the Insights pages; `GET /dashboard/overview` no longer has a web
caller.

## Current figures and history

A figure labelled as current is always live and counted over the viewer's
scope; stored snapshots are only the history behind a trend line.

- `GET /dashboard/executive-summary` returns the open counts by priority class
  (`p0_open` .. `p3_open`, the open lens, their sum is `findings_total`) and
  `scoped`: true when the figures are counted over the viewer's data scope.
  The Insights pages read these.
- `GET /dashboard/risk-trend` reads the daily `risk_snapshots`, which are
  organization-wide. A scoped viewer gets no trend and the web says "Trend not
  available for your scope" instead of zeros. The chart caption names the date
  of the last snapshot.
- The stored days count what the current figures count: no held finding, no
  compliance finding, nothing on a private program asset. Days written before
  that rule keep their count (`risk_snapshots.open_rule` is NULL); the first
  day of the new rule carries `open_rule_changed` and the Program health chart
  marks it. The spec is [figures agree](../specs/figures-agree.md).
- A stored day also keeps `findings_open_work`, the part of `findings_open`
  that is not informational ([dashboard metrics](dashboard-metrics.md#open-findings-and-informational-findings)).
  `findings_open` itself is never rewritten. A day written before has no work
  figure and the trend returns null for it, unless it was recounted: such a
  point carries `recounted` and `recounted_on`. `dash_open_day.informational`
  is filled for days written from the upgrade on.
- Older days get their work only when an operator asks for it, with
  `open-work-recount` in the API container. It previews by default and prints,
  per organization, the days to recount, the days whose total recounted from
  history differs from the stored one, and the days left blank. `-apply` writes
  `findings_open_work` and `work_recounted_at` and prints the run;
  `-undo <run> -apply` empties exactly those days. The count is the open
  findings now minus the net change of every later day, so it uses each
  finding's current severity and priority. A day before the finding history, or
  whose work would be larger than its stored count, stays blank. Days counted
  under an older open rule are reported: their informational part also holds
  what that rule still counted (held, compliance and private program findings).
  Run it after the dashboard facts have caught up with ingest.
- "How many more or fewer are open" has one source, the daily facts
  (`net_open_delta`): the net change of `flow.new_vs_fixed`, the weekly brief
  and `open_change` of the executive summary, which Program health shows. It is
  not opened minus fixed: an accepted finding and a false alarm leave the open
  count too, a finding that is held leaves it that day, and one that is reopened
  or released comes back that day. The text names each of these.
- "Open findings" on a dashboard figure counts the work of the open lens: the
  findings list's `state=open` with `informational=false`, as
  [dashboard metrics](dashboard-metrics.md#dashboard-widgets) says.
  `GET /findings/stats` counts the list itself: its `open_count` equals
  `by_state.open`, informational findings included, and the scheduled report
  uses it.
- Time to remediate is read from one place, `GET /dashboard/mttr-analytics`
  over 90 days (`overall_hours`), on the Executive page.
- A failed read shows an error with Retry on the card it feeds; a figure with
  no denominator (no scannable asset, nothing to validate, no approval
  decided, nothing fixed) shows "—" with the reason (the widget's
  `not_measured` state), never 0, in neutral colours.
- A widget that throws while rendering shows its own error with Retry (a
  per-widget error boundary, `WidgetErrorBoundary`); the rest of the
  dashboard renders.
- A widget with nothing to count in the viewer's scope shows its empty state,
  not a big 0.

## Ownership: organization and personal dashboards

Design: [RFC-021](../rfcs/RFC-021-customizable-dashboards.md) (§11 is the ownership model).

Every dashboard is a name, a description, a column count and a widget layout
(at most 40 widgets, at most 4 KB of config per widget). There are two kinds,
stored in one table (`user_dashboards.kind`):

| | Organization | Personal |
|---|---|---|
| Owner | the organization (`user_id` NULL) | one user |
| Numbers | the whole organization | the owner's own data scope |
| Who sees it | holders of `dashboards:org:view`, optionally narrowed to an audience of roles or teams | its owner only |
| Who changes it | holders of `dashboards:org:manage` (owner and admin by default), audited | its owner |
| How many | up to 50, ordered, one may be the organization default | up to 30 per person, one may be the person's default |
| Sharing | the dashboard is the shared view | share = send a copy of the layout; the recipient gets a personal dashboard of their own |

### Shipped

- **Model and API.** Personal dashboards under `/api/v1/me/dashboards`
  (list, create, read, replace, delete, default, schedule, share; create with
  `from_organization_dashboard_id` is "duplicate to mine"). Organization
  dashboards under `/api/v1/organization/dashboards` (list, create, read,
  replace, delete, default, order, audience, schedule).
  Organization defaults under `/api/v1/organization/settings/dashboards`. Gates are listed in
  the [authorization matrix](authorization-matrix.md#dashboards-apiv1medashboards-apiv1organizationdashboards).
- **Permissions.** `dashboards:org:view` replaced `dashboard:aggregate`
  (migration `dashboard_ownership`): every role, template role and API key
  scope holding the old permission holds the new one. The migration writes one
  `role.permission_migrated` audit row per custom role (with its members) and
  one notice to every active owner and administrator of an organization where
  members gained it through a custom role, naming them. `dashboards:org:manage`
  is granted to owner and admin.
- **Full-data grade.** Organization dashboards show organization-wide numbers
  (names in their lists follow the reader, see "Scope and isolation"), so `dashboards:org:view` counts like full data
  access (`permission.IsFullDataGrade`): a role holding it is privileged, an
  outside member holding it needs a second factor at sign-in, and binding such a
  role to a team is owner-only with a recent sign-in.
- **Audience.** `dashboard_audience (tenant_id, dashboard_id, principal_type
  role|group, principal_id)`. No rows: every `dashboards:org:view` holder sees
  the dashboard. With rows, a viewer must hold one of the roles (directly or
  through an active team, `v_user_role_grants`) or be in one of the active teams.
  An audience only narrows: its members still need `dashboards:org:view`.
  Outside the audience the dashboard is left out of the list and is 404 by id,
  so its existence does not leak. Managers see every organization dashboard and
  its audience. Roles and teams must belong to the organization (system roles
  allowed); a deleted role or team simply stops matching (fail closed).
- **Refresh schedule.** `refresh_schedule` is `manual`, `5m`, `15m`, `1h`,
  `6h`, `daily` (with `refresh_daily_minute`, UTC) or NULL for the organization
  default (`settings.dashboards.default_refresh_schedule`, 1h when unset).
  `next_refresh_at` and `paused_at` are kept for the refresher. A schedule is
  refused when it is shorter than the organization's **refresh floor**: the
  limit `dashboard_refresh_floor_minutes` ([limits](limits.md)) when it is set
  and longer than 5 minutes, else 5 minutes. The hosting plan (control plane) or
  the operator (Console > organization limits, or the self-service defaults)
  sets the floor; a floor that cannot be read refuses the change. Managers set
  organization schedules (audited); owners set their personal ones.
- **Copies.** "Duplicate to mine" and "Share layout" copy the name,
  description, columns and widgets into a new personal dashboard (`origin`
  `duplicated` or `shared`, name suffixed " (2)" when taken). No data, schedule,
  audience or default travels with a copy, and the copy is computed for its new
  owner's scope. Sharing needs recipients who are active members of the same
  organization (at most 10 per call, skipped when they already have 30) and is
  audited.
- **Audit.** `dashboard.org_created`, `org_updated`, `org_deleted`,
  `org_default_set`, `org_reordered`, `audience_changed`, `schedule_changed`
  (organization dashboards), `dashboard.layout_shared`,
  `dashboard.settings_updated`, `dashboard.flow_panel_added`,
  `dashboard.flow_panel_undone`. Plain views are not audited.
- **Exposure flow panel (offered once).** Dashboards that existed before the
  exposure flow metric get the panel once, at the top. `user_dashboards.flow_panel_at`
  records the offer: NULL on every existing row (eligible), `now()` on every
  new row (never auto-offered). The web app opens an eligible dashboard it may
  edit, calls `POST /api/v1/me/dashboards/{id}/flow-panels` (organization:
  `POST /api/v1/organization/dashboards/{id}/flow-panels`, needs
  `dashboards:org:manage`) once, and shows "Exposure flow added at the top"
  with Undo (`DELETE .../flow-panels/{widget_id}`). The add is one `UPDATE`
  guarded by `flow_panel_at IS NULL` in the caller's tenant and owner, so a
  second or concurrent call changes nothing (`added: false`). An empty layout
  or one that already holds an `exposure.flow` widget is only marked. Undo
  removes the widget only when it is an `exposure.flow` panel (400 otherwise)
  and never clears `flow_panel_at`, so a removed panel is not added again.
  Both the add and the undo are audited for personal and organization
  dashboards. Someone else's personal dashboard and other tenants' dashboards
  answer 404; an organization dashboard without the manage permission, 403.

### Threat model

| Actor | Can | Cannot |
|---|---|---|
| Member without `dashboards:org:view` | their own personal dashboards | list, read or duplicate organization dashboards (403) |
| Org viewer outside an audience | the other organization dashboards | see that the dashboard exists (left out, 404) |
| Org viewer | read and duplicate visible organization dashboards | change any (403) |
| Org manager | every organization dashboard change, audited | read anyone's personal dashboard |
| Colleague / administrator | — | read or change another person's personal dashboard (404: personal queries filter on the owner) |
| Another tenant | — | anything: every query filters on the caller's tenant; an audience entry of another tenant is refused |
| Sharer | send a layout copy to members of the same organization | push data or access, or reach users outside the organization |

Numbers on organization dashboards are computed once for the organization by
the platform, never with a person's access, so nobody's access is borrowed when
a manager leaves.

### Editing a dashboard's details

"Edit details" in the dashboard's menu on `/` opens the details form
`/dashboards?edit=<id>` (name, description, columns); an organization
dashboard opens `/dashboards?edit=<id>&kind=organization`, offered to
`dashboards:org:manage` only and saved through
`PUT /api/v1/organization/dashboards/{id}` (the server checks the permission
and the audience; a viewer gets 403, a dashboard outside the audience 404).
A copy of a template stores the template's name and description in the
viewer's language and opens on the dashboard.

The form copies what it opens with, so it waits for a fresh read. A dashboard
that is not there, a refusal and a failed read each say so, with Back. "New
dashboard" opens the same form (`/dashboards?new=1`); nothing is stored until
it is saved.

### Two editors of one dashboard

Spec: [dashboard-two-editors.md](../specs/dashboard-two-editors.md). A save
replaces the whole dashboard, so it names the version it started from. Every
dashboard the API returns has a `revision`, a hash of its name, description,
columns and layout (`pkg/domain/dashboard/revision.go`; a new default, order,
schedule or audience does not change it). `PUT` takes it back as
`expected_revision` and compares it on the locked row: another content is
answered with 409 `DASHBOARD_CHANGED` and nothing is stored. The web always sends
it, from the copy the editor or the form opened with, and then offers to load
the newer version or to save the person's own as a copy
(`components/save-conflict.tsx`). Left out, the save replaces what is stored.

### Planned

- The organization management section on `/dashboards` (create, order,
  default, audience).
- Refreshing a person's dashboards soon after their own changes (coalesced,
  counted against the Refresh now budget).

### Key files

- `pkg/domain/dashboard/` — model, kinds, schedule, audience, caps;
  `widget_spec.go` and `metric_catalog.go` (typed widgets)
- `web/src/features/dashboards/api/widget-spec.ts` — spec types, catalog hook, helpers
- `web/src/features/dashboards/components/dashboard-home.tsx` — the `/` page (switcher,
  freshness, actions); `dashboard-view.tsx` and `widget-view.tsx` — the one renderer
  (a frame and error boundary per widget); `web/src/features/dashboards/api/widget-adapter.ts` — widget results to
  kit shapes and states; `landing.ts` — which dashboard `/` opens; `metrics.ts` — names,
  definitions and units of the catalog metrics (i18n namespace `dashboards`);
  `editor/` — `dashboard-editor.tsx` (grid, keyboard, undo), `widget-gallery.tsx`,
  `widget-config-panel.tsx`, `history.ts`, `layout-ops.ts`, `spec-ops.ts`
- `internal/app/dashboard/widgets/` — widget results, scopes, limits;
  `snapshot.go` (snapshots, Refresh now, refresher);
  `internal/infra/postgres/dashboard_snapshot_repository.go`,
  `internal/infra/controller/dashboard_snapshots.go`,
  `migrations/003260_dashboard_snapshots.up.sql`;
  `internal/infra/postgres/dashboard_widget_repository.go` — fact reads;
  `web/src/features/dashboards/api/widget-data.ts` — result types and hooks
- `internal/app/dashboard/service.go` — authorization, audit, copies, floor
- `internal/infra/postgres/user_dashboard_repository.go` — tenant- and owner-bound queries, audience SQL
- `internal/infra/http/handler/user_dashboard_handler.go`, `internal/infra/http/routes/dashboard.go`
- `migrations/*_dashboard_ownership.up.sql`
- Tests: `internal/infra/http/routes/dashboard_ownership_db_test.go`,
  `tests/integration/migration_dashboard_ownership_test.go`

## Widget spec

A widget is a query over the metric catalog plus how to draw it. A typed
widget has `widget_type` `metric` or `note` and a `config` of this form
(stored in the layout, at most 4 KB):

```json
{
  "v": 2,
  "id": "w_7f3a",
  "title": "",
  "data": {
    "kind": "metric",
    "metric": "findings.open",
    "filter": {"severity": ["critical", "high"], "kev": true, "asset_group_id": ["<id>"]},
    "group_by": ["severity"],
    "time": {"range": "inherit", "bucket": "auto", "compare": "previous_period"},
    "limit": 10
  },
  "viz": {"type": "bar", "options": {"orientation": "horizontal", "show_table": false}},
  "target": {"op": "<=", "value": 0},
  "drill": "auto"
}
```

- **Catalog.** `pkg/domain/dashboard/metric_catalog.go` lists every metric,
  the fact dimensions it may be filtered and grouped by, its polarity (which
  direction of a change is good), whether it reads a time window, and the
  result shape per group-by count. The web reads it from
  `GET /api/v1/me/dashboards/widget-catalog` (static, the same for every
  caller, no organization data; any signed-in member).

  | Metric | Shape (no group-by) | Group-by | Facts |
  |---|---|---|---|
  | `findings.open` | scalar (1: category, 2: matrix) | severity, priority, source, SLA state, age band, KEV, reachable | F1 |
  | `exposure.priority_open` | scalar, preset P0+P1 | as above | F1 |
  | `intel.kev_open` | scalar, preset KEV | as above | F1 |
  | `findings.age_bands` | matrix severity × age band | as above | F1 |
  | `sla.within` | ratio | none | F1 |
  | `coverage.discovery` | ratio: ledger-tracked assets in scope whose every applicable capability succeeded in the coverage window (a failed, timed-out, paused or never-run capability leaves the asset uncovered; scope-blocked rows and the platform DNS checks are not required); nothing tracked is not measured; opens the uncovered assets | none | coverage ledger + `assets` |
  | `exposure.open_by_priority` | time series by priority (P0-P2) | priority or severity | F1 + F2 |
  | `flow.new_vs_fixed` | time series of flows | none | F2 |
  | `fix.time_to_fix` | duration (1: category) | priority or severity | F2 |
  | `fix.next`, `sla.at_risk` | items (ranked findings) | none | F3 |
  | `crown_jewels.exposed` | scalar (assets), preset P0+P1, filter priority only | none | F1 + `assets` |
  | `ctem.loop` | stages (the five CTEM stages) | none | see "CTEM metrics" |
  | `attack_paths.to_crown_jewels` | paths (reachable crown jewels) | none | attack-path scoring + `assets` |
  | `exposure.flow` | flow (sources, funnel, classes, stages, outcomes) | none | F1 + `findings` + receipts, see "Exposure flow and intake" |
  | `ingest.intake` | intake (receipts per source, noise, health) | none | `ingest_receipts`, see "Exposure flow and intake" |
  | `surface.new_assets` | category: assets added in the window by asset type, with the previous window | none | `assets`, see "Attack surface and accepted risk" |
  | `certificates.expiry` | category: certificates expired, or expiring within 7, 8-30 and 31-90 days | none | `assets` |
  | `surface.posture` | posture: grade A to F, score, the six category deductions, the next grade and how many fix-plan steps reach it; building until the first computation, not measured with no surface asset; module `attack_surface`, `assets:read` on a personal read; opens `/attack-surface/posture` | none | `easm_posture_assets`, see [easm-posture.md](easm-posture.md) |
  | `exceptions.expiring` | category: accepted findings whose acceptance ends within 7, 8-30 days or later | none | `findings` |
  | `intel.emerging_threats` | category: open emerging-threat alerts affecting the scope, by level (immediate, digest, listed) and `unsure` (no known version); module `threat_intel` | none | `threat_alerts` + `threat_alert_assets`, see "Emerging threats" |

- **Shapes and visualizations.** scalar: stat, progress; ratio: progress,
  stat; duration: stat; category: bar, column, table, donut, stat; time
  series: area, line, column, table (a flow: diverging, column, table, never
  an area); matrix: heatmap, table, column; items: list, table; stages: loop, table;
  paths: paths, table; flow: flow, table; intake: intake, table; posture: posture, table. The first is
  the default; a widget without `viz.type` gets it.
- **Validation** (`ParseWidgetSpec`, on every create, update and copy of a
  personal or organization dashboard): the config is decoded with unknown
  fields refused; the metric must be in the catalog; filter and group-by
  dimensions must be ones the metric allows, with values from their enums
  (severity, priority, source, SLA state, age band); asset group filters are
  ids (at most 10) resolved inside the reader's tenant at read time, so an id
  of another organization matches nothing; the visualization must fit the
  result shape; a target applies only to a single figure; `drill` is `auto`
  or `none` (no URLs); a note takes only text (at most 2,000 characters,
  rendered as sanitized markdown). Widget ids are unique within a dashboard.
  The stored config is the normalized spec, so nothing unvalidated is kept.
- **Legacy tiles.** Any other `widget_type` is a legacy tile drawn by its id;
  its config is never read. `LegacySpec` maps the legacy ids the facts can
  answer (open findings, by severity, past SLA, within SLA, time to fix
  critical, P0 open, KEV) to the equivalent spec for the data endpoint.
- **Threat model.** A widget config is user input stored in a shared layout
  (organization dashboards, shared copies). It can name only catalog metrics,
  fact dimensions and enum values; it carries no SQL, field names outside the
  catalog, URLs or HTML. Tenant and scope are never part of a spec: the data
  endpoint takes them from the caller (personal) or the organization
  (organization dashboards) at read time.

## Widget data

| Route | Who | Numbers |
|---|---|---|
| `GET /api/v1/me/dashboards/home` | any signed-in member; the organization list only with `dashboards:org:view` or `:manage`, the figures only with `dashboard:read` | the same lists and the same figures as the per-dashboard routes, for the same caller (no query path of its own) |
| `GET /api/v1/me/dashboards/{id}/data` | `dashboard:read` and the dashboard's owner (another person's dashboard is 404) | the caller's own data scope; per-metric permission applies (below) |
| `GET /api/v1/organization/dashboards/{id}/data` | `dashboards:org:view` (403 without), inside the audience (404 outside) | the whole organization |
| `POST /api/v1/me/dashboards/widget-preview` | `dashboard:read` | one spec, the caller's own data scope (400 when the spec would be refused on save) |

The dashboard home opens with `GET /api/v1/me/dashboards/home?choice=<kind>:<id>`:
one response with `personal`, `organization` (absent when the caller cannot
read organization dashboards), `landing` and the landing dashboard's `data`.
The server applies the landing rule: the remembered `choice` while it is in
the caller's lists, else the caller's own default, else the organization
default (or its first dashboard), else the caller's first own dashboard. A
malformed, deleted, foreign or out-of-audience `choice` is ignored without a
word, so it tells nothing about what exists. When the figures cannot be read
at that moment (busy, no `dashboard:read`) `data` is left out and the page
reads the dashboard's `/data` route, which reports why. The page seeds its
cache from the response and does not wait for the bootstrap.

A personal read also needs the permission of what a metric counts:
`findings:read` for finding metrics, `assets:read` for asset metrics
(`crown_jewels.exposed`, `coverage.discovery`, `attack_paths.to_crown_jewels`).
A widget the caller may not read comes back `unsupported` with reason
`forbidden` and no figure, also when the figures come from a stored snapshot.
Organization dashboards are organization-wide by design and follow
`dashboards:org:view`.

Every widget of the layout gets a result: typed widgets, and the legacy
tiles the facts can answer (`LegacySpec`); other legacy tiles answer
`unsupported` and keep their live rendering. Each result names its state
(`ready`, `not_measured` with a reason such as `no_denominator` or
`too_few_fixed`, `building` while the organization's first fact build runs,
`unsupported`, `error`), its shape payload, the metric's polarity, the
widget target and whether it is met, and `drill`: the findings list counted
with the same filter (absent when the list cannot express the filter
exactly: age band, "no SLA", KEV or reachable false, several asset groups).
One failing widget never fails the others.

How each figure is computed (`internal/app/dashboard/widgets`,
`internal/infra/postgres/dashboard_widget_repository.go`):

- **Counts** (F1, open lens): the sum of `finding_count`, grouped by up to
  two dimensions. When the filter and group-by use only dimensions the
  history carries (severity, priority, asset group), the previous period is
  the open count at the end of the previous window (open now minus the net
  changes since, from F2) and a scalar gets a sparkline of the open count at
  each bucket end; otherwise `previous_reason` is `previous_not_in_history`.
- **Within SLA** (F1): open findings with an SLA not breached over open
  findings with an SLA; no SLA in scope is `not_measured`, never 0 % or 100 %.
- **Time to fix** (F2): the fix-hours histograms of the days in the window,
  summed; the median and p90 are estimated inside the doubling hour buckets
  (`bucketed: true`); fewer than 5 fixes is `not_measured`.
- **Open by priority over time** (F1 + F2): the open count per key at each
  bucket end (day up to 31 days, week up to 90, month beyond), ending at the
  live count. **New vs fixed** (F2): opened and fixed per bucket, with totals
  for the window and the previous one.
- **Fix next, SLA at risk** (F3): the in-scope partitions' top 10 merged
  (exact for up to 10 rows; only the asset group filter, which does not cut
  into the rank order); list fields are read from `findings` by id inside
  the tenant, and a finding no longer open is left out. A row carries the finding's EPSS probability (`epss`, 0 to 1) read from
  the same `findings` row; it is omitted when the feed has no score. The `items` value of
  Fix next also carries `total`: the open count of the list the widget opens
  (priority P0 to P2 plus the widget's asset group filter), read with the same
  filter and the same server-built read scope as the rows, so it equals the
  total of the opened Findings list. SLA at risk opens no list of that count
  and sends no `total`.

### CTEM metrics

The CTEM story on the dashboard is three catalog metrics, drawn by the
`loop` and `paths` visualizations and the `stat` of a count. They are
current figures (no time window or comparison) and, like every widget,
computed for the read's scope and stored in the snapshot.

| Stage of `ctem.loop` | Figure | Second figure | Opens | Not measured when |
|---|---|---|---|---|
| Scoping | crown jewels in scope (`assets.is_crown_jewel`) | crown jewels with an open P0/P1 finding | `/assets?is_crown_jewel=true&program_assets=exclude` | never (0 designated is "designate crown jewels") |
| Discovery | % of assets the coverage ledger tracks (`asset_coverage`, a capability that applies) where every applicable capability succeeded in the last 30 days (scope-blocked rows and the platform DNS checks are not required) | assets not covered | `/assets?coverage=uncovered&program_assets=exclude` | the ledger tracks no asset in scope |
| Prioritize | open P0 findings (F1) | open KEV findings (F1) | the findings list of the same filter | never |
| Validate | % of open findings with validation evidence (the Validation overview's coverage) | retests completed in the last 30 days | `/validation` | no open finding in scope |
| Mobilize | % of open findings with an SLA that is not breached (F1) | breached findings | the breached findings list | no open finding has an SLA |

- Each stage has a state (`good`, `warn`, `crit`, `not_measured`):
  coverage shares are good from 80 %, need attention from 40 %; open P0 is
  off track from 5 and needs attention from 1; with no open P0 the Prioritize
  stage still needs attention while a known-exploited (KEV) finding is open,
  and is good only with neither; within SLA is good from 90 %, needs attention
  from 70 %. `focus` is the stage with the largest gap (the first off track,
  else the first that needs attention); the web marks it as the current step.
- `crown_jewels.exposed` counts crown jewels with an open finding of the
  filter's priorities (F1 rows of the asset, with the campaign rule). It
  opens the findings of those priorities on crown jewels grouped by asset
  (`asset_crown_jewel=true&group=asset_id`): the number of groups is the
  figure.
  With no crown jewel designated in the read's scope it is `not_measured`
  (`no_crown_jewels`), never a 0 that meets a "0 exposed" target.
- `attack_paths.to_crown_jewels` reads the attack-path scoring (the whole
  organization's relationship graph, cached for 5 minutes per organization
  and API process) and keeps the crown jewels reached from a public entry
  point, or entry points themselves, that are in the read's scope, not
  deleted and not program-only (`VisibleAssets`). It returns the reachable
  count, the designated count (so "none designated" and "none reachable"
  differ) and the top rows (name, type, criticality, number of entry points
  reaching it, depth, path score; at most `limit`, 10). Entry points and
  intermediate hops are never named; the number of entry points reaching a
  crown jewel is the same figure the attack-path page shows the viewer.
  It is `not_measured` when no crown jewel is designated in scope
  (`no_crown_jewels`) and when the organization has no relationship data
  and nothing is reachable (`no_relationship_data`): "none reachable" is
  only a figure when there is something to reach and a graph to reach it
  through.
- The asset list filter `coverage=covered|uncovered` and the findings
  filter `asset_crown_jewel` use the same predicates as these figures, so a
  figure equals its list for the same viewer. Dashboards leave program-only
  assets out; the lists show them unless `program_assets=exclude` (assets).
- Tests: `dashboard_ctem_widgets_db_test.go` (a scoped member, a campaign
  tester, a member without scope rows and an administrator: crown jewels,
  coverage, validation and attack paths outside the scope, program-only
  assets and another tenant's assets never count or show; figures equal the
  asset and findings lists), `internal/app/dashboard/widgets/ctem_test.go`
  (every stage reads the server-built scope, not-measured stages carry no
  value, out-of-scope crown jewels never reach the result).

### Exposure flow and intake

Two catalog metrics carry the dashboard's first screen: where findings come
from, what the platform removed as noise, and where findings went. Both are
read for one window (the spec's range, 30 days by default; no comparison)
and stored in the snapshot like every widget, so opening the dashboard
costs no extra request and no query.

`exposure.flow` (visualization `flow`):

| Part | Figure | Opens |
|---|---|---|
| Actionable | open findings of classes P0 to P3 (F1), by class; the classes sum to it | `/findings?state=open&priority_class=...` |
| Open | every open finding (F1), by severity | `/findings?state=open` (`&severity=`) |
| Past SLA | open findings with a breached SLA (F1) | the breached findings list |
| In progress | findings with status `in_progress` now | `/findings?status=in_progress` |
| Fixed, Accepted, False positive | findings closed with that status in the window (`resolved_at`) | `/findings?status=...&resolved_at_gte=<window start>` |
| Stages | the `ctem.loop` stages, same read | as `ctem.loop` |
| Intake | the `ingest.intake` value (organization reads only) | as below |

`ingest.intake` (visualization `intake`) sums the receipts
([ingest receipts](ingest-receipts.md)) with activity in the window, per
source: the source group (`sensor`, `import`, `connector`, `ci`, `platform`,
the receipt kind's group) and the tool (`unknown` when the source named
none). A source is the tool that reported: one receipt can carry reports of
several tools (a scan run of several steps, a CI run with several scanners),
and each report adds its counts to its own tool's row of the receipt
(`ingest_receipt_tools`), never to the first tool that reported. Findings
the platform derives itself (the inventory version matcher) are booked on a
`platform` receipt per organization and UTC day under the tool
`version-match`, so they appear as their own source instead of on no
receipt or on the discovery tool whose report named the software.

- Per source: receipts, received, created, still detected, reopened,
  closed, suppressed, not stored (skipped or failed), the latest receipt
  (time, status, id) and the usual interval (the median time between its
  receipts; three receipts or more).
- Assets and kind: `assets` is the assets the source's reports created or
  updated. A discovery tool sends assets, not findings, so a source with no
  findings received and some assets is `kind: discovery`; the version
  matcher is `platform`; anything else is `detection`. Assets are not part of
  the funnel, which counts findings only.
- Senders (`instances`): who sent the source's reports, busiest first, with
  received, assets, health and the latest time: a sensor (named and linked to
  its page only when it is one of the organization's own sensors), a CI
  repository, a connector source name, an upload, or the platform. Their
  figures sum to the source's, and the source's health is the worst of its
  senders' (a failing sensor shows on every tool it feeds). Receipts written
  before senders were recorded name none (uploads and CI runs are backfilled
  from the receipt).
- Health: `failed` when the latest receipt failed; `stale` when nothing
  came for more than twice the usual interval and at least a day; `ok`
  otherwise. A source with fewer than three receipts is never stale.
- A source whose senders include a stale one is stale, and its note names
  that sender's own last receipt (`health_last_at`), not the freshest
  sender's. A sender's `released` is its reports applied from the results
  quarantine; the card says "Includes N released from quarantine".
- Noise: received splits into new or reopened (created plus reopened:
  the receipt list's New and Reopened totals added), merged into findings
  that exist (the rest after new, reopened, suppressed and not stored: still
  detected, repeats within a report and the other outcomes), suppressed and
  not stored. These four sum to received. Suppressed by an approved rule is
  the list's Suppressed total; the receipt counts it apart from created (a
  suppressed new finding is never also counted as created), so it is its own
  part and New does not contain it, and the removed noise (received minus new)
  counts it once.
  One definition per label: the intake summary, the noise headline,
  the hero funnel and the source tooltip all use it.
- Reconciliation: the noise also carries the receipts' full split
  (`seen_again`: still detected; `repeated`: the `merged` outcome;
  `outcomes`: every other receipt outcome, summed from
  `ingest_receipt_tools.outcomes`; `unaccounted`: what none of them
  explains, from receipts written before outcomes were counted). The
  funnel keeps two steps, received and new or reopened; the tooltip of
  either step lists every row that is not zero.
- Funnel: received and new or reopened are the period's flow (received is
  at least new or reopened); actionable is a stock (open findings of
  classes P0 to P3 now), so the hero shows it once, apart from the flow
  (the ring centre on a wide card, the headline on a phone), never as a
  third step that can be larger than the first.
- False positive: the findings closed as false positive in the window, the
  same figure as the flow's.
- Each source figure opens the receipt list with the same filter
  (`/findings/imports?origin=&tool=&since=`). The list's tool filter keeps
  every receipt the tool reported on, and its `totals` for a tool are that
  tool's own rows, so the figure equals the list it opens.

Scope: receipts count findings across the organization and are not
asset-scoped, so the intake is computed only for a read with no data scope
(an organization dashboard, or a personal dashboard of the owner), the same
rule the receipt list uses to show every receipt. Any other personal read
gets the flow without intake (`intake_reason: organization_only`) and the
intake widget is `not_measured` (`organization_only`): never an estimate and
never organization volumes. No source sent anything in the window:
`no_receipts`.

Tests: `dashboard_flow_widgets_db_test.go` (organization read: sources,
health, noise, another tenant's receipts and receipts outside the window
never count, each source figure equals the receipt list's totals, each
findings figure equals the findings list; personal reads: a scoped member,
a member without scope rows and the owner, the out-of-scope false positive
never counts, receipts only for the owner; receipt list filters refuse
malformed values), `internal/app/dashboard/widgets/flow_test.go`.

Display (web `components/dashboard-kit/exposure-flow-viz.tsx`): the layout
follows the widget's own width. Below 660 px (a phone) the answer comes
first: actionable now with its priority split as one bar and four figures,
the outcomes as a grid, the stages as a list (each figure names what it
measures, the state is an icon and words from one shared set, "Act here" is a
separate pill), then the sources. Sources are a ranked bar list
(`ranked-bars.tsx`) by findings or by assets and by tool or by source
instance, healthy sources with nothing folded into one line, unhealthy ones
always shown; a refresh that changes the order moves rows (no motion under
reduced motion) and marks the change. Every figure is a link of at least
44 px on a phone. Part-to-whole bars are `stacked-bar.tsx`; a test keeps
the kit to one component per pattern (`shared-patterns.test.ts`).

### Story widgets: levers, weekly brief, key figures

Three metrics tell the dashboard's story above the fold. Like every widget
they are computed by the refresher into the snapshot (never on open), read
through `FactReader` with the scope the server built for the read, and carry
the list each figure counts (`drill`, or none where no list has exactly that
total). Code: `internal/app/dashboard/widgets/levers.go`, `brief.go`,
`kpis.go`; web `components/dashboard-kit/story-viz.tsx`.

- **`exposure.levers`** (shape `levers`): at most three actions, each with an
  exact effect (the figure before and after its list is gone), ranked by the
  risk points they clear (the remediation formula, P0 8, P1 4, P2 2, P3 1,
  severity for unclassified findings):
  - `kev_open`: open KEV findings; effect on P0-P1 open (or on KEV open when
    none of them is P0-P1);
  - `sla_breached`: open P0-P1 findings past their SLA; effect on within SLA,
    `num / (den - n)`;
  - `one_fix`: the proposed remediation suggestion that clears the most risk
    points over its members that are open and in the read's scope
    (`FactReader.TopFix`, `dashboard_levers_repository.go`); pentest findings
    are never counted, so a fix found only on pentest findings never reaches
    a reader outside the campaign; effect on P0-P1 open;
  - `blind_spot`: tracked assets with no successful run in the coverage
    window; it takes the last slot while coverage is under 90 % (unmeasured is
    not safe) and never competes on points.
  Cards carry kind and numbers only (plus a one-fix suggestion title); the web
  words them from translated templates. No asset names are shown.
- **`brief.weekly`** (shape `brief`): up to three deterministic sentences:
  the last seven days' new against fixed findings, those reopened, held or
  released, and those closed another way (accepted, false alarm, gone), worded by the net change (F2, chips without a link,
  daily flows are not a list), the first lever, and the P0-P2 findings due soon
  and past their SLA (or the KEV open count when there are none); `quiet` when
  nothing applies. No generated text.
- **`exposure.kpis`** (shape `kpis`, viz `kpi`): P0-P1 open, KEV open, within
  SLA, median time to fix and discovery coverage in one card, each computed
  by the same code path as its single-figure metric; a figure that cannot be
  measured is `not_measured` with its reason, never 0. A tile may carry
  `parts`: P0 and P1 (one grouped read of the same facts, so they add up to
  the tile), the findings past their SLA and the assets without a scan in the
  coverage window. The card leads with a tile that has a split and shows past
  SLA as a count.

Permissions on a personal read: the widgets need `findings:read`; without
`assets:read` the parts read from the coverage ledger are removed on the way
out (`maskAssetParts`): the coverage tile becomes `unsupported`/`forbidden`,
the blind spot lever and a brief sentence that words it are dropped.

Tests: `widgets/levers_test.go` (ranking, exact effects, every read uses the
server-built scope, masking), `postgres/dashboard_levers_db_test.go` (TopFix:
data scope, no-scope member, pentest exclusion, dismissed suggestions, cross
tenant).

### Attack surface and accepted risk

Three breakdown metrics (kind `breakdown`, shape `category`, default
visualization `bar`) answer "what changed on our attack surface", "which
certificates need renewing" and "which accepted risks come back soon". Like
every widget they are computed by the refresher into the snapshot, read
through `FactReader` with the scope the server built for the read
(`assetWhere` / `findingWhere`: tenant first, deleted and program-only assets
left out, the data scope, the campaign rule), and each row carries the list
it counts. Code: `internal/app/dashboard/widgets/surface.go`,
`internal/infra/postgres/dashboard_surface_repository.go`.

| Metric | Rows | A row opens | Not measured |
|---|---|---|---|
| `surface.new_assets` (timed, previous period allowed) | one per asset type with an asset added (`created_at`) since the window's first day; with a comparison, also types that had additions only in the previous window (no link) | `/assets?types=<type>&first_seen_after=<first day>&program_assets=exclude` | never; nothing added is the empty state |
| `certificates.expiry` (current) | `expired` (expiry before now), `within_7d`, `within_30d` (after 7 days, before 30), `within_90d` (after 30, before 90); the expiry is the asset list's expiry expression | `/assets?types=certificate&expires_after=...&expires_before=...&program_assets=exclude` (strict bounds, the list's own comparisons) | `no_certificates`: no certificate in scope, never "0 expiring" |
| `exceptions.expiring` (current) | `within_7d` (ends at or before now + 7 days), `within_30d` (after 7, at or before 30), `later`; every acceptance ends (the database caps it), so the bands cover all accepted findings | `/findings?status=accepted&acceptance_expires_at_lte=P7D` (and `_gt` / `_lte` for the others) | never; no accepted risk is the empty state |

- An empty band has no link. The band bounds are taken at the snapshot time;
  a relative findings filter (`P7D`) is evaluated when the list opens, so a
  band equals its list up to the refresh interval.
- Permissions on a personal read: `assets:read` for `surface.new_assets` and
  `certificates.expiry`, `findings:read` for `exceptions.expiring`; without
  it the widget is `unsupported` with reason `forbidden` and no figure, also
  from a stored snapshot.
- Threat model: the rows name asset types and fixed band keys only, never an
  asset or a finding; the counts follow the read's scope, so a scoped member
  never learns how many assets or acceptances exist outside it, and another
  tenant's rows never count (every statement starts with `tenant_id = $1`).
- Tests: `widgets/surface_test.go` (rows, bands, links, not measured, every
  read uses the server-built scope, permission masking),
  `routes/dashboard_surface_widgets_db_test.go` (a scoped member, a member
  without scope rows and an administrator: assets and findings outside the
  scope, program-only certificates and another tenant's rows never count or
  show; every band equals the asset or findings list it opens).

### Empty and unmeasured widgets

One rule for every widget: no figure is drawn until there is something to
count. A findings figure in a scope that has never held a published finding
(any status, the read's asset rule, data scope and campaign rule) is
`not_measured` with reason `no_findings`, never a `0`, an empty chart or a met
target. `FactReader.HasFindings` is read once per dashboard read (a probe in
the read's context) and applies to the counts, ratios (SLA), durations,
series, ranked lists, crown jewels exposed and accepted risks ending. The
exposure flow is not measured only when the scope has no finding and, on an
organization read, no source sent anything; the KPI strip marks its four
findings tiles `no_findings` and keeps the coverage tile (with no tile
measured, the whole strip is `no_findings`); the levers with no lever and
the brief with no lever sentence are `no_findings` too, never "nothing
stands out". Asset, coverage,
certificate and attack path figures never read findings and are unaffected.
Code: `internal/app/dashboard/widgets/empty.go`.

The web routes every "nothing has come in yet" reason (`no_findings`,
`no_tracked_assets`, `no_certificates`, `no_receipts`) and every empty ready
result (no rows, or a series whose every bucket is zero) to the frame's one
compact `no_data_yet` state: "No data yet", the reason, and the next step the
caller may take (Import results or Set up a scan, behind that page's
permission). Such a widget, and a not-measured one, takes one grid row
whatever its stored height, so an empty dashboard never shows tall blank
cards. Other reasons
(`too_few_fixed`, `no_denominator`, `no_crown_jewels`, `organization_only`,
`forbidden`) keep the grey "—" with the reason. Tests:
`widgets/empty_test.go`, `web/src/features/dashboards/__tests__/empty-states.test.tsx`.

The KEV count (`intel.kev_open`) carries its population: `scalar.of` is the
open findings with the widget's filter minus the KEV condition, and
`of_drill` the list it counts, so the stat reads "3 of 40 open" and a 0 is
read correctly.

### Discovery coverage by cause

`coverage.discovery` says why the rest is not covered. `ratio.causes` splits
the uncovered assets (tracked, not covered in the coverage window) by one
cause per asset, read from the ledger rows of the asset with no success in
the window, first match in this order:

| Cause | Ledger row | Who acts |
|---|---|---|
| `no_sensor` | last outcome `not_dispatched` (no eligible sensor took the check) | platform or operator: deploy or widen a sensor |
| `platform_failure` | a platform-side failure: `platform_fail_streak > 0` or a known platform-side outcome (stalled, failed, unfinished, tool error, egress refused, sensor network or proxy fault) | operator: fix the sensor or proxy |
| `paused` | state `paused` | whoever paused it |
| `target_unreachable` | an observation of the target: unreachable, timeout, edge blocked or challenged, rate limited | the organization: the target or what stands in front of it |
| `never_run` | never attempted | wait for the planner, or check its schedule |
| `overdue` | ran before, not within the window | the planner's next run |
| `out_of_scope` | refused by scope policy (`blocked`), only when nothing above applies | the organization's scope |
| `other` | only rows outside the requirement (per-vantage rows, DNS checks) | none |

The outcome lists come from `pkg/domain/coverage` (one source with the
target-versus-platform rule). Each cause row opens
`/assets?coverage=uncovered&coverage_cause=<cause>&program_assets=exclude`;
the asset list filter `coverage_cause` uses the same SQL expression
(`postgres.CoverageCauseCondition`), so a row equals its list, and the causes
sum to the uncovered count. A fully covered share reads no causes. The cause
keys are a closed list (`dashboard.CoverageCauses`, validated by the asset
list input); an unknown key is ignored.

Threat model: the cause rows name fixed keys only, never an asset or a
target; they follow the read's asset scope like the share, so a scoped member
never learns the causes of assets outside it; the cause expression is built
from package constants, and the cause value on the list is a bound parameter.
Tests: `widgets/empty_test.go` (order, links, scope),
`routes/dashboard_empty_coverage_db_test.go` (a scoped member, a member
without scope rows and an administrator: program-only assets and another
tenant's ledger rows never count; each cause equals its asset list; the
causes sum to the uncovered count; no findings is not measured; the KEV
population equals its findings list).
### Closure quality, campaigns and detection quality

Three more breakdown metrics answer "are our fixes real", "which remediation
campaign is late" and "which tool should we tune". Same rules as above:
computed into the snapshot by the refresher (and Refresh now), read through
`FactReader` with the server-built scope, each row with the list it counts.
Code: `internal/app/dashboard/widgets/quality.go`,
`internal/infra/postgres/dashboard_quality_repository.go`.

| Metric | Rows | A row opens | Not measured |
|---|---|---|---|
| `findings.closure_quality` (timed, previous period allowed, polarity neutral) | `closed_by_person` (status `resolved`, `resolved_at` in the window, `resolved_by` set), `closed_automatically` (the same with no person recorded: the platform closed it on its own), `reopened` (a fixed finding came back: `last_reopened_at` in the window; the regression trigger sets it, never a person's undo or a seen-again flap), `ready_to_close` (pending, eligible Ready to close proposals now, not windowed; no previous figure) | `/findings?status=resolved&resolved_at_gte=<first day>&resolved_by_null=false` (`=true` for automatic), `/findings?state=all&last_reopened_at_gte=<first day>`, `/findings/ready-to-close` | `no_closures`: nothing fixed or reopened and no proposal |
| `remediation.campaign_progress` (current, polarity higher better, unit percent) | active campaigns with a task the reader sees, the latest first (most overdue tasks, then a passed due date, then the least done), at most 5; value = done tasks / visible tasks; `n` = visible tasks; `total` = the same share over every active campaign the reader sees | `/remediation/campaigns/<id>` | `no_active_campaigns` |
| `detection.fp_rate_by_tool` (timed, no previous period, polarity lower better, unit percent; organization dashboards only) | per `tool_name`, findings closed as `false_positive` in the window / findings closed (fixed or dispositioned, `resolved_at` in the window); a tool with fewer than 20 closes (`MinToolClosed`) is left out, never shown as "50 %"; at most 8, highest rate first; `n` = closes; `total` = the rate over the tools shown | `/findings?status=false_positive&tool_name=<tool>&resolved_at_gte=<first day>` (the denominator is the same list with `state=closed`) | `organization_only` on a personal read; `too_few_closed` when no tool reaches the minimum |

- The findings list gained two filters for these rows: `resolved_by_null`
  (only whether a person closed it, not who) and `last_reopened_at` (ranges).
- Ready to close is counted with the Ready to close list's own statement and
  scope (asset scope or the finding's assignee), so the row equals the
  `badges.ready_to_close` count and the list for the same person. The
  window rows use `findingWhere`, like every finding widget.
- Campaigns use the campaign list's rules: a restricted reader sees the
  campaigns they created or own and those with a task holding a finding in
  their scope; counts are over their scope (out-of-scope tasks are left
  out), except a campaign they own, counted whole; an organization read
  counts every campaign whole. The rows carry the campaign name (`label`),
  which every reader of that dashboard may see on the campaign list.
- Tool names are not asset-scoped, so the false-positive rate is read only
  for a whole-organization scope (organization dashboards, and an owner's
  personal dashboard, whose data scope is the organization, as for the
  intake); any other personal read is `organization_only` and never queries
  it.
- Permissions on a personal read: `findings:remediation:read` for
  `remediation.campaign_progress`, `findings:read` for the other two;
  without it the widget is `unsupported` with reason `forbidden`, also from a
  stored snapshot.
- Threat model: every statement starts with `tenant_id = $1` and binds its
  values (window bounds, tenant, user); the spec carries only the metric id
  and time range, never a scope or a tool. A scoped member's counts follow
  their scope (no oracle on findings, proposals or tasks outside it); a
  member without scope rows sees "not measured" or only campaigns they own.
  A tool name reaches the web only as a URL-encoded value of `tool_name` and
  as plain text, never as markup. A stored snapshot read after a permission
  loss is masked on the way out.
- Tests: `widgets/quality_test.go` (rows, order, links, minimum, not
  measured, organization only, every read uses the server-built scope,
  permission masking), `routes/dashboard_quality_widgets_db_test.go` (a
  scoped member, a member without scope rows and an administrator: each
  closure row equals the findings list it opens, Ready to close equals the
  list's count, campaign visibility and counts, drafts and another tenant's
  rows never count or show, a lost permission masks the stored figures; the
  false-positive rate is the same for every organization viewer, leaves out
  a small tool and another tenant, and equals the false-positive list over
  the closed list).

### Ticket noise

Four breakdown metrics answer "do the tickets we send help or swamp the
teams": organization dashboards only (an issue carries findings a member
may not see, so any other personal read is `organization_only` and reads
nothing). Computed into the snapshot by the refresher like every widget, from
the tenant's `ticket_links` (own links, any state: an issue deleted later was
still made). Code: `internal/app/dashboard/widgets/tickets.go`,
`internal/infra/postgres/dashboard_ticket_repository.go`; on the Operations
template.

| Metric | Rows | Not measured |
|---|---|---|
| `tickets.per_team_week` (timed, no previous period, polarity lower better) | per owning team: issues made in the window ÷ weeks in the window (one decimal), busiest first, at most 10; `label` = the group name, `none` = no team; `n` = issues; `total` = all issues per week. The team: the task's assignee group; for a finding, its earliest group routing, else the earliest primary, then secondary, group owner of its asset | `no_tickets` |
| `tickets.findings_per_ticket` (timed, no previous period, polarity higher better) | issues made in the window by findings carried: `1`, `2_4`, `5_plus` (a task issue counts the task's current members, a finding issue its finding links, in both cases only findings that pass `findingWhere`; an issue with none is left out, here and in `tickets.per_team_week`); `total` = issues | `no_tickets` |
| `tickets.out_of_step` (current, polarity lower better) | active finding issues now: `finding_closed_issue_open` (finding closed, issue `todo` or `in_progress`), `issue_done_finding_open` (issue `done`, finding open); an issue whose state was never received is not counted | never (0 and 0 is the goal) |
| `tickets.outcomes` (timed, no previous period, polarity lower better, unit percent) | of the findings behind an issue (directly or through a task) closed or reopened in the window: `reopen_rate` (reopened in it), `false_positive_rate`, `duplicate_rate`; `n` = those findings | `too_few_ticket_closes` under 10 (`MinTicketCloses`) |

- Rows carry no list link: the findings list cannot filter on a ticket yet.
- Threat model: every statement starts with `tenant_id = $1`, joins groups,
  findings, tasks and members on the same tenant, and binds the window
  start; the spec carries only the metric id and range. Findings pass the
  same rules as every finding widget (`findingWhere`): a branch-only finding,
  or one on a deleted or program-only asset (a private bug-bounty program),
  adds no issue, state or close. A group name reaches
  the web as plain text, and every organization viewer may see group names.
  Permission on a personal read: `findings:read`.
- Cost (20 tenants, 400 000 findings, 200 000 links, one tenant with
  20 000): about 0.1 s per statement, at snapshot refresh only; the reads use
  `idx_ticket_links_tenant_integration` and the members' and groups'
  existing indexes, so no index was added.
- Tests: `widgets/tickets_test.go` (organization only, the read's tenant,
  rows, per-week figure, minimum, no comparison),
  `postgres/dashboard_ticket_repository_db_test.go` (another tenant's links
  and a program-only finding never count, team, sizes, out of step, outcomes, the window).

### Emerging threats

`intel.emerging_threats` ("Emerging threats affecting you", kind `breakdown`,
shape `category`, default visualization `bar`) answers "which new threats do
we act on now". It is computed into the snapshot like every widget. Code:
`internal/app/dashboard/widgets/intel.go`,
`internal/infra/postgres/dashboard_intel_repository.go`.

- **Same statement as the list.** The figure is read with `alertSummary`
  (`internal/infra/postgres/threat_alert_read.go`), the statement the alert
  list (`GET /api/v1/emerging-threats`) uses for its summary strip: the
  tenant first, an alert counted only when at least one of its assets is in
  the read's data scope (`threat_alert_assets`, `filterspec.ScopeSQL`). A
  personal read uses the owner's data scope, so a scoped member counts only
  the alerts the list shows them; an organization read counts every alert.
- **Rows.** `immediate`, `digest`, `listed`, `unsure` (in this order,
  ordinal): the open alerts with a confirmed or likely host in scope, by level,
  then the open alerts whose hosts in scope all have an unknown version. A row
  opens `/emerging-threats?view=affected&level=<level>` or `?view=unsure`,
  whose total equals the row; an empty row has no link. The list page reads and
  writes its filters (`view`, `level`, `state`, `exposure`, `search`, `page`,
  `per_page`) in the URL with the list API's names (`web/src/features/emerging-threats/url-filters.ts`).
- **Not measured** `no_threat_alerts`: no alert in any state has ever
  affected an asset in the scope, so "no open alert" is not shown as an
  all-clear. Alerts seen but none open is a real empty figure. The decision
  uses the scope's own alerts, never the organization's, so it tells a scoped
  member nothing about alerts outside their scope.
- **Permission** on a personal read: `vulnerabilities:read` (the alert
  list's permission); without it `unsupported` / `forbidden`, also from a
  stored snapshot.
- **Module** `threat_intel` (the module the alert routes are gated on), see
  "Module awareness".
- Threat model: cross-tenant (every statement starts `a.tenant_id = $1`, and
  the in-scope join repeats `taa.tenant_id = a.tenant_id`); counting oracle
  (counts and the not-measured decision follow the read's scope); stored
  snapshot replay after the module is turned off or the permission is lost
  (masked on the way out); injection (the spec carries only the metric id,
  the scope values are bound parameters, the level keys are fixed).
- Tests: `widgets/intel_test.go` (levels, links, not measured, scope,
  permission, module off), `routes/dashboard_intel_widget_db_test.go` (a
  scoped member, a member without scope rows and an administrator: alerts
  outside the scope and another tenant's alerts never count or show; every
  level equals the alert list it opens; module off on a stored snapshot, the
  catalog and the list).

### Sensor fleet and compliance benchmarks

Two breakdown metrics answer "can our sensors do their work" and "where do we
fail our benchmarks". Both are computed into the snapshot like every widget,
and each is read through the code of the page it opens, so a row equals its
list for the same reader. Code: `internal/app/dashboard/widgets/operations.go`.

| Metric | Rows | A row opens | Not measured |
|---|---|---|---|
| `sensors.state` (current, polarity neutral, group `operations`, module `sensors`) | the organization's sensors by operational state, in ladder order (online, degraded, late, stale, offline, idle, never connected, disabled, revoked); a state with no sensor is left out | `/sensors?state=<state>` | `no_sensors`: the organization has no sensor, never "all healthy" |
| `compliance.benchmarks` (current, polarity higher better, unit percent, group `compliance`) | per benchmark over the read's assets: passed / (passed + failed), `n` = passed + failed; the list's order (most failures first), at most 8; a benchmark with nothing passed or failed has no rate and is left out; `total` = the rate over the rows shown; the label is the benchmark name and version | `/findings?practice=compliance` (the compliance view of the findings list, same rates over the same assets) | `no_benchmarks`: no benchmark checked on an asset in the scope |

- **Same computation as the page.** `sensors.state` calls
  `SensorHandler.FleetStateCounts`, which counts the sensors `GET /sensors/stats`
  counts with the same health policy and clock (`by_state` and the widget share
  `fleetStateCounts`). `compliance.benchmarks` calls
  `ComplianceCheckRepository.ListBenchmarks`, the statement of
  `GET /findings/compliance/benchmarks`, with the read's tenant and asset scope.
- **Scope.** Sensors are an organization resource, not assets: the sensors page
  shows the whole fleet to every holder of `sensors:read`, so the figure is the
  same on a personal and an organization dashboard. The benchmarks follow the
  read's data scope (`dataScopeCond` on the posture row's asset): a scoped
  member counts only the assets they can see.
- **Permissions** on a personal read: `sensors:read` for `sensors.state`,
  `findings:read` for `compliance.benchmarks` (the routes' own); without it
  `unsupported` / `forbidden` with no figure, also from a stored snapshot.
- Threat model: cross-tenant (the fleet is listed for the read's tenant only;
  the posture statement starts `p.tenant_id = $1`); counting oracle (benchmark
  rates and the not-measured decision follow the read's scope; the fleet holds
  no asset); stored snapshot replay after a permission loss or with the
  sensors module off (masked on the way out); injection (the spec carries only
  the metric id; scope values are bound parameters; state keys are a closed
  list). Rows carry state keys, benchmark keys and names (shown as plain text),
  never a sensor host, an asset or a finding.
- Tests: `widgets/operations_test.go` (order, links, bounds, not measured,
  read scope and tenant, permission masking, module off),
  `handler/sensor_fleet_health_db_test.go` (the widget counts equal
  `/sensors/stats` `by_state`; another organization counts none).

### Module awareness

A catalog metric may name the tenant module it reads (`Metric.Module`). While
that module is off for the organization (the module gate,
`middleware.ModuleGate.IsReadable`: on, or in its read-only grace):

- the widget catalog (`GET /api/v1/me/dashboards/widget-catalog`) leaves the
  metric out, so the gallery never offers it;
- a widget of it is not computed and reads `unsupported` with reason
  `module_off` and no figure, never a 0. The mask also runs on the way out
  of every read (`forViewer`, personal and organization), so a snapshot
  stored while the module was on is not served after it is turned off; a
  snapshot that holds a `module_off` widget whose module is on again is
  computed afresh on the next open instead of waiting for the refresh;
- the web dashboard does not draw the widget at all (`DashboardView`); the
  layout keeps it, so it comes back when the module is turned on again.

The module gate is a feature switch, not the security boundary: the
permission mask and the data scope apply as for every widget. Without a gate
(tests, tools) every module is readable.

### Scope and isolation

- The tenant comes from the authenticated caller; every statement starts
  with `tenant_id = $1`. Asset group filters resolve inside the tenant.
- **Personal** reads (and previews) use the caller's data scope
  (`datascope.ResolveStrict`: scope rows for a member, hidden private
  program assets for an unrestricted one, nothing for a member without
  scope rows) and the pentest campaign rule for the caller unless they are
  an administrator (an API key never is). A personal dashboard of a holder
  of `dashboards:org:view` still follows their own scope, so its figures
  equal their findings list.
- **Organization** reads compute the whole organization (findings without
  an asset included), pentest findings counted. Totals are the same for every
  reader; names follow the reader. Every data, refresh and home read leaves
  through one exit that filters a copy of the stored result:
  list rows apply the viewer's campaign membership; a viewer with a limited
  data scope gets only rows on assets they can see now (one visibility query
  per read, rows without an asset left out), no fix titles, and only the
  campaigns their own campaign list returns; without the metric's permission
  (`findings:read`, `remediation:read`, `attack_surface:paths:read`) there are
  no names at all, and without `findings:read` no out-of-scope count. Such a
  widget carries `names_limited: true`, whether or not anything was left out,
  and never a count of what was. The catalog fields `needs` (a permission every
  reader must hold) and `about_person` (refused on organization dashboards)
  apply at the same exit; a new metric kind must say whether it carries names
  (`org_names_test.go`).
- Every read leaves out findings on program-only and soft-deleted assets,
  like every dashboard read.
- Results are stored per dashboard (see "Snapshots and refresh"): a
  personal snapshot only for its owner and only while their scope is
  unchanged, an organization snapshot for every permitted viewer. Reads are
  bounded: 2 at a time per user, 6 per organization, 12 per API process
  (429 with `Retry-After`), 5 s per statement and 20 s per dashboard.
- A pentest finding without a campaign is stored under the all-f campaign
  id, which matches no membership: like any campaign finding it counts in
  flows and time to fix only for organization-wide and administrator reads
  (F2 has no source column, so the campaign id alone decides).
- Previews are limited per person: a burst of 24, then one every 2 s (per
  API process; 429 with `Retry-After`).
- Tests: `dashboard_widget_data_db_test.go` (figures equal the findings list
  for a scoped member, a campaign tester, a full-data member, a member
  without scope rows and an administrator; another tenant's and unpublished
  findings never show; organization reads, 403 without the permission, 404
  outside the audience and for another person's dashboard; preview refusals;
  measured SLA and time to fix), `dashboard_org_names_db_test.go` (names on an
  organization dashboard follow the reader, totals do not), `internal/app/dashboard/widgets` unit tests.

## Snapshots and refresh

Opening a dashboard reads its stored snapshot (`dash_snapshots`, one row per
dashboard); it does not compute. A snapshot is computed on open only when
there is none, when the layout changed (`layout_hash`), or, for a personal
dashboard, when the owner's scope changed since it was computed
(`scope_key`), or when it was computed before the organization's dashboard
facts were first built (`facts_built_at` empty: every widget "being built")
and the facts exist now, or when its `computed_at` lies more than five minutes
ahead of the server clock (`shared.StampedInFuture`: stamped while the host
clock ran ahead; the refresher also takes such a snapshot at once, unless that
refresh already failed). The web reads a computed time ahead of the browser
clock as "now", never "Updated in 3h" (`formatTimeAgo`, `RelativeTime past`). The data and preview routes of "Widget data" return the
snapshot with `computed_at`, the effective `refresh_schedule` (the
organization default resolved), `next_refresh_at` (absent for manual or
paused), `stale` (older than twice the schedule, or the last refresh failed)
and `last_refresh_error`.

| Route | Who | Effect |
|---|---|---|
| `POST /api/v1/me/dashboards/{id}/refresh` | `dashboard:read` and the owner (404 for anyone else) | recompute and store now |
| `POST /api/v1/organization/dashboards/{id}/refresh` | `dashboards:org:view` inside the audience | recompute and store now |

- **Refresh now budget**: once a minute per person and dashboard, 30 an hour
  per organization whoever asks (`dash_refresh_requests`; the check and the
  insert run under a per-tenant transaction lock, so concurrent requests
  cannot both pass). Over budget: 429 with `Retry-After`. A refresh that
  took the budget and then found no read slot free gives it back; a
  computation that started and failed (timeout, canceled request) keeps it,
  so a failing dashboard cannot be recomputed faster than the budget.
- **One refresh per dashboard at a time**: Refresh now and the refresher take
  the dashboard's lock (`pg_try_advisory_xact_lock`, held by an open
  transaction until the recompute ends, so a crashed request frees it). A
  Refresh now while another runs answers 429 without using the budget; the
  refresher skips a dashboard that is being refreshed.
- **Refresher** (`dashboard-snapshots` controller, every minute, one replica):
  claims the snapshots whose `next_refresh_at` is due with `FOR UPDATE SKIP
  LOCKED` and a 5-minute lease, recomputes them, and sets the next time from
  the schedule (also written to `user_dashboards.next_refresh_at`). A failure
  keeps the last good snapshot, records `last_error` and retries within 15
  minutes. Manual and paused dashboards are never refreshed on a schedule.
  Refresh-now records older than a day and personal snapshots nobody opened
  for 14 days are pruned (recomputed on the next open).
- **A widget that fails** (`snapshot_keep.go`) keeps its last figure; the others get their new one.
  The figure comes only from the stored snapshot of the same tenant, owner, kind and `scope_key`, and
  only for the same question (widget type and config: moving or resizing a widget keeps it). Its time
  is sent as `figures_at` once it is older than the refresh schedule, and the card shows it. Without
  an earlier figure the widget is `error`, as before. When no widget could be computed, `computed_at`
  stays the time of the figures. The dashboard is computed again after 5 minutes, then 10, 20 and 40,
  at most an hour, plus up to a quarter at random, never later than its schedule. Page views read the
  stored result and compute nothing. A manual or paused dashboard is not tried again by itself.
- **Personal snapshots** are computed for the owner as they are now: in a
  request from the caller's data scope; in the refresher from the owner's
  membership (administrator and owner from the role, scope through
  `datascope.ResolveForStrict`, which fails when the enforcer is not wired).
  An owner who is no longer an active member has the snapshot removed and
  nothing computed on their behalf. A trigger on `tenant_members` deletes a
  member's personal snapshots as soon as the membership is deleted, suspended
  or offboarded (migration `dashboard_snapshots_member_removal`). `scope_key` fingerprints the kind of
  scope, the owner's scope rows (restricted) or the private program assets
  hidden from them (unrestricted), and their pentest campaigns (hashes only);
  a snapshot whose key differs from the owner's current key is never served,
  so a narrowed scope takes effect on the next open. A result computed while
  the scope changed is returned but not stored.
- **Organization snapshots** (`scope_key` `organization`) hold
  organization-wide figures once for every permitted viewer. Their lists keep
  each pentest finding's campaign in the stored data; on every read the rows
  of campaigns the viewer is not a member of are removed (administrators see
  all) and the campaign fields are cleared from the response.
- **Isolation**: a snapshot row carries the tenant and the dashboard; it is
  written only for a dashboard of that tenant (and, personal, of that owner)
  in one statement, and read by tenant and dashboard after the dashboard
  service authorized the caller. Nothing is cached in memory.
- Tests: `dashboard_snapshot_db_test.go` (served from the snapshot until
  Refresh now; per-person and per-organization budget; scope widened and
  narrowed take effect at once; layout change; another person's dashboard
  404; failed refresh shown as stale; one organization snapshot, per-viewer
  campaign rows, no campaign fields in responses; the refresher recomputes
  due snapshots and drops the one of a member who left);
  `dashboard_snapshot_hardening_db_test.go` (one refresh in flight per
  dashboard, refund, preview limit, pentest findings without a campaign in
  the trends); `dashboard_snapshot_migrations_db_test.go` (member removal
  trigger, the all-f campaign id and the rebuild request, up and down);
  `snapshot_keep_test.go` (a failed widget keeps its figure, its time, the
  retry distance, no computation on page views, never across scopes).

## Fact layer

### Why per asset

One tenant's members see different asset sets: a restricted member's data
scope is the rows of `user_accessible_assets`, which every list already
filters on. Facts are kept **per asset**, so any scope applies as a join:

- viewer scope: join the facts to the viewer's `user_accessible_assets` rows
  (`(user_id, tenant_id, asset_id)` is the unique index, so the join is
  index-only);
- published scope: the organization, or the members of chosen asset groups;
- the hidden-program rule and soft-deleted assets apply through a join to
  `assets` at read time.

Opening a dashboard then sums a bounded number of fact rows instead of
scanning the findings table.

### Tables

Every table has `tenant_id` first in its key and `REFERENCES tenants ON
DELETE CASCADE`. Facts hold ids only (no names, titles or text). Findings
without an asset are stored under the all-zero asset id
(`00000000-0000-0000-0000-000000000000`), which never matches an asset, an
asset group or a viewer's scope: an organization-wide read includes them, a
scoped read never does (the same rule as the findings list).

| Table | Grain | Columns |
|---|---|---|
| `dash_asset_state` (F1) | asset × dimension combination | `lens` (open, fixed, dispositioned, obsolete, out_of_scope), `severity`, `priority_class` (`none` = unclassified), `sla_state` (ok, warning, breached, none), `source`, `kev`, `reachable`, `age_band` (0-30, 31-60, 61-90, 90+ for open findings, `na` otherwise), `pentest_campaign_id` → `finding_count`, `epss_sum` |
| `dash_asset_day` (F2) | asset × UTC day × severity × priority × `pentest_campaign_id` (as in F1), monthly partitions on `day` | `opened`, `fixed`, `dispositioned`, `reopened`, `net_open_delta`, `fixed_within_sla`, `fix_hours_hist` (12 log2 buckets: under 1 h, 1-2 h, ... 1024 h and more) |
| `dash_asset_rank` (F3) | asset × list kind × partition, top 10 | kinds `fix_next` (priority, severity, newest), `sla_due` (earliest SLA deadline), `oldest` (first detected); `finding_id`, `priority_class`, `severity`, `sort_at` |
| `dash_dirty_assets` | one row per pending mark | `tenant_id`, `asset_id`, `reasons` (bits), `marked_at` |
| `dash_fact_status` | tenant | `rebuilt_at` (last full rebuild, NULL = never built), `aged_marked_at` |
| `dash_ingest_day` | tenant × UTC day × source kind (`sensor`, `import`, `connector`, `ci`) × tool | `reports`, `received`, `created`, `still_detected`, `reopened`, `closed`, `skipped`, `failed`, `suppressed`. Not per asset and not maintained by the facts maintainer: the receipt writer upserts it in the transaction that records each ingest ([ingest-receipts.md](ingest-receipts.md)); kept 13 months; organization-wide only |

The daily snapshot (`dash_open_day`) is not a fact: it is a record, and is never derived again. See
[Daily snapshot](#daily-snapshot).

What is stored, exactly:

- **Published findings only.** Pentest `draft` and `in_review` findings are
  never stored, and neither are branch-only findings (the lists leave both
  out by default). The lens follows `pkg/domain/vulnerability/finding_lens.go`;
  `dash_finding_lens()` is its SQL form, and a test fails if the two differ.
- **Pentest findings keep their campaign.** For `source = 'pentest'`,
  `pentest_campaign_id` is the campaign (the all-f id
  `ffffffff-ffff-ffff-ffff-ffffffffffff` when the finding has none, which no
  campaign membership matches; migration
  `dashboard_facts_pentest_no_campaign`, which also requested a full
  rebuild); for every other source it is the all-zero id. A viewer-scope read
  applies the campaign membership rule on it
  (`source <> 'pentest' OR pentest_campaign_id IN <the viewer's campaigns>`),
  and a published read can leave pentest findings out or include them.
- **SLA state** is `findings.sla_status` folded: `on_track` → ok, `warning`
  → warning, `overdue` and `exceeded` → breached, anything else → none. On a
  fixed finding, ok means fixed within the SLA and breached fixed late.
- **Age band** is computed from `first_detected_at` (or `created_at`) when
  the asset is recomputed. Because it moves with time alone,
  `dash_mark_aged_assets` marks the assets whose open findings crossed a
  31, 61 or 91-day boundary since its last run.
- **F2 is derived from finding timestamps**: opened on the day of
  `first_detected_at`, fixed and dispositioned on the day of `resolved_at`,
  each with the finding's current severity and priority. A finding that was closed or held and counts
  again leaves the open count on the day it was closed or held and is back on the
  day it was reopened or released (`reopened`, `held` and `released` are counted
  apart). Each such period is a row of
  `finding_open_gaps` (`kind` `closed` or `held`), written by a trigger with the change itself. When two findings
  are merged, each row keeps its own periods and days; `kind` `merged` keeps the day the survivor was found itself
  when it takes over an earlier first-seen date (docs/specs/figures-agree.md). Periods from
  before that table existed are not known, so a change that reaches back further carries
  `change_known_since` and the page says from which date it is complete
  (`dash_fact_status.change_known_since`, empty for an organization created later). A closed finding without `resolved_at` is
  counted neither as fixed nor as dispositioned, and leaves the open count on
  the day it was opened, so it never counts as open. With that rule, for
  any scope and day D: open findings at D = open findings now (F1) minus the
  sum of `net_open_delta` after D. The window is the start of the month
  13 months ago onwards (`dash_history_start()`).
- **F3 ranks per partition**: the non-pentest findings of the asset, and
  each pentest campaign separately. A list for a scope merges the in-scope
  partitions' top 10 and is exact for up to 10 rows after the campaign rule
  is applied.

Indexes: the primary keys above; `dash_asset_state (tenant_id, lens,
priority_class) INCLUDE (finding_count)`; `dash_asset_day (tenant_id,
asset_id, day)`; `dash_asset_rank (tenant_id, kind, asset_id, rank)`;
`dash_dirty_assets (tenant_id, asset_id)` and `(tenant_id, id)`.

Row-level security policies exist on all five tables in shadow mode, like the
other tenant tables; isolation is enforced by `tenant_id` in every query.

### Out of scope and obsolete findings

Two states of `dash_asset_state` hold what no other figure counts:

- `out_of_scope`: an open finding whose asset is out of scope
  ([out-of-scope.md](out-of-scope.md)). It is in no widget, trend or rank list. Every dashboard read carries its
  total for the read's own scope as `out_of_scope` (`open`, `critical` and the findings list that shows them), and
  the page prints one line under the widgets: "Out of scope: 28 open findings (3 critical)". The line needs
  `findings:read`, and is absent when nothing is hidden.
- `obsolete`: a finding that went away without a fix (`ClosureReason.IsObsolete`). It leaves the open count on its
  close date and is never counted as fixed, in the state, the daily flow or the time to fix.

The live dashboard queries (executive summary, statistics, program and cycle metrics, risk snapshots) leave
out-of-scope findings out the same way, and the executive summary returns `out_of_scope_open` and
`out_of_scope_critical`. Risk snapshots already stored are history and are not rewritten.

### Change marking

AFTER triggers append `(tenant_id, asset_id, reasons)` to
`dash_dirty_assets`. No aggregation runs in a trigger.

| Table | Trigger | Reason bit |
|---|---|---|
| `findings` | insert and delete: statement-level over the transition table, one row per distinct asset | 1 |
| `findings` | update: statement-level over the old and new transition tables; marks the findings whose fact inputs changed (status, severity, priority_class, sla_status, sla_deadline, source, is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, asset_id, branch_only, asset_out_of_scope, epss_score, resolved_at, last_reopened_at, practice, verification_state, closure_reason, created_at), and the old asset of a moved finding | 1 |
| `findings` | the same update trigger, for findings with a CVE: cve_id, cvss_score, exploit_available, and whether the row says a fix is known | 64 |
| `findings` | the same update trigger, for findings with a CVE: last_seen_at | 128 |
| `finding_remediation_keys`, `remediation_task_members` | insert, delete, and update of the finding (for members also role and left_at), statement-level; marks the asset of the finding when it has a CVE | 64 |
| `assets` | insert, delete, update of asset_type, criticality, status, is_crown_jewel, exposure, is_internet_accessible, deleted_at, program_only, environment, and going out of scope or back | 2 |
| `asset_group_members` | insert, update, delete (statement-level) | 4 |
| `asset_owners` | insert, update, delete (statement-level) | 8 |
| (time) | `dash_mark_aged_assets` | 16 |

A mark never fails the write that caused it. The only constraint a mark can
break is the tenant foreign key, during the cascade of a tenant delete (the
tenant row is already gone in that transaction), so a mark whose tenant no
longer exists is skipped; the cascade removes every fact of the tenant. The
trigger functions have no `EXCEPTION` block, which would open a
subtransaction per statement on the busiest write path.

An asset merge deletes the merged assets' facts and change marks (derived
data) and marks the kept asset, so the facts loop recomputes it from the
findings it received (`mergeDashboardFacts` in
`internal/infra/postgres/asset_merge_plan.go`).

Updates that change no fact input insert nothing. A re-sighting that moves
`last_seen_at` of a finding with a CVE leaves one 128 mark per asset. On `findings` all three triggers are statement-level, so a
bulk change of 10,000 findings on one asset writes one queue row, not
10,000. A row-level update trigger limited to the input columns was measured
as the alternative: free on re-sightings but 11-13 % slower on bulk status
changes, while the statement-level trigger stayed within measurement noise on
every write path. On `assets` the update trigger is row-level with a `WHEN`
clause on the watched columns, because the risk worker updates assets
constantly and those updates must cost nothing.

Reasons 2, 4 and 8 do not change F1-F3 (they hold no asset attributes); they
tell the snapshot refresher that a published asset-group scope or an asset
attribute it groups by changed.

Bits 64 and 128 belong to the prepared CVE figures
([spec](../specs/prepared-cve-figures.md)). Nothing reads them yet: the facts
refresh claims and drops them without recomputing. The views
`dash_figure_inputs` and `cve_figure_inputs` list the columns each set of
figures is computed from; a test writes every one of them alone and expects a
mark, and another refuses code outside tests that switches triggers off.

Two writes set no mark, and ask for a full recount of every organization
instead (`dash_request_full_recount()`, a `requested` run of the maintainer):

- Emptying `findings`, `finding_issue_links`, `finding_remediation_keys` or
  `remediation_task_members` (TRUNCATE). A trigger on the table asks.
- A migration that switches triggers off. It has to call the function itself;
  `scripts/check-migrations.sh` refuses one that does not, and neither the
  destructive-change marker nor the label waives that. A repair by hand with
  triggers off calls it too: `SELECT dash_request_full_recount();`

Such a request is also the organization's one "Rebuild dashboard data" request
of that hour.

### The dirty queue: no lost marks, no waiting

The queue is append-only with no unique key. A writer adds a row unless an
unclaimed row for the same tenant, asset and reason already exists; it finds
that row with `FOR KEY SHARE SKIP LOCKED` and keeps the lock until it
commits. The maintainer claims rows with `FOR UPDATE SKIP LOCKED`.

- A row the maintainer has claimed is skipped by the writer, which adds a new
  row: the change is picked up on the next pass.
- A row a still-running writer holds is skipped by the maintainer: it is
  claimed only after the writer commits, when its change is visible.
- Writers never block each other (key-share locks are compatible) and never
  wait for the maintainer.

So the queue stays near one row per dirty asset even under bursts, and grows
by at most a few rows per asset when nothing consumes it.

### Recompute and rebuild

| Function | Use |
|---|---|
| `dash_recompute_asset(tenant, asset) → integer` | Recomputes F1, F2 (history window) and F3 of one asset from its findings in one statement, writes only differences, returns the number of fact rows changed (0 when nothing changed). Serialised per asset by a transaction advisory lock; reads and writes only that tenant's rows. |
| `dash_rebuild_tenant_batch(tenant, after, limit) → uuid` | One step of a full rebuild: the next `limit` assets after `after` by id. Returns the last asset id, or NULL after the final step (findings without an asset, removal of facts of assets that no longer exist, `dash_fact_status.rebuilt_at`). |
| `dash_mark_aged_assets(tenant, since, until) → integer` | Marks assets whose open findings crossed an age band in `(since, until]`, records `aged_marked_at`. |
| `dash_asset_day_ensure_partitions(from_month, months) → integer` | Creates F2 monthly partitions (migrations call it; the migrator owns the schema). The first migration creates 13 months back through two years ahead, plus a default partition. |

Go entry point: `internal/infra/postgres/dashboard_facts_repository.go`
(`RecomputeAsset`, `RebuildTenant`, `MarkAgedAssets`). `RebuildTenant`
calls the batch function in a loop, each step its own short transaction, so
a rebuild never holds locks across the tenant and is safe on a live
database; running it again changes nothing.

### Rollout

- The migration only creates tables, functions and triggers; it computes no
  facts. The `dashboard-facts-reconcile` controller builds every tenant whose
  `dash_fact_status.rebuilt_at` is NULL (a resumable first run), and the
  `dashboard-facts` controller keeps it current from the queue.
- Disk: about 2-5 % of the findings table size for F1-F3 (estimate: about
  0.1 GB for a 1k-asset tenant, 0.7 GB at 100k assets, 1.5 GB at 1M assets,
  for 10M findings).
- Write cost: measured with `scripts/perf/dashboard_fact_triggers_bench.sql`
  (see the pull request that added the layer for numbers); run it on a
  scratch `*_test` or `*_bench` database only.

## Facts maintainer

Two leased controllers (`internal/infra/controller/dashboard_facts.go`), each
run by one replica at a time, so a long rebuild never delays the queue.

### Queue: `dashboard-facts` (every 30 s)

- Lists the tenants with change marks and serves them in round-robin from
  the tenant after the one served last, each for at most a 5 s slice within a
  25 s tick: one busy tenant cannot starve the others. A tenant that waits
  alone, or is the last one left, gets the rest of the tick; one that still
  has marks after its slice gets another turn while there is time.
- Four assets of a tenant are recomputed at once, each lane on a database
  connection of its own. An asset belongs to one lane by its id, so two lanes
  never wait for each other's per-asset lock.
- Each claim is one call of `dash_process_dirty(tenant, n, lane, lanes,
  soft)` (n = 500 at most), one transaction: it claims the oldest rows of the
  lane's assets that are not
  parked with `FOR UPDATE SKIP LOCKED` (never a row a running writer or
  another maintainer holds), ORs the reason bits
  per asset, recomputes the assets whose bits include 1 (findings) or 16 (age
  band), and deletes exactly the claimed ids. Reasons 2, 4 and 8 (asset row,
  group membership, ownership) do not change per-asset facts and are consumed
  without a recompute. After two fifths of its bound a claim starts no further
  asset: what it did is kept, and the marks of the rest stay for the next
  claim. A failure rolls the whole claim back: marks stay, facts stay.
- Only fact rows that differ are written. An upsert that changes nothing
  still reads, locks and logs its row; that was most of the cost of a refresh.
  Measured at 2 million findings, 1,000 assets marked: 292 s of work before,
  29 to 31 s now with four lanes, 93 to 99 s when every row is new.
- Assets are recomputed in id order, as full runs do, so two transactions
  never wait on each other's per-asset locks in a cycle.
- Each claim is bounded: `statement_timeout` is 5 s (less when the tick has
  less left, and no claim starts with under 1 s), `lock_timeout` is 2 s. The
  bound is always below the tick's own deadline, so a claim that runs out of
  time is stopped by the database as a timeout and handled, never canceled
  with the tick.

### A stuck queue

A claim that stops at its bound is rolled back, so claiming the same rows
again would stop again on every tick: the queue would never move and the
tenant's dashboards would stay stale (before this, the log showed
`process dashboard dirty queue: pq: canceling statement due to user request`
every 30 s for one tenant). Instead:

1. The lane's claim size drops to a quarter (500, 125, 31, 7, 1) and
   doubles back after each claim that finishes. Counted in
   `openctem_dashboard_fact_batch_stops_total{reason}` (`statement_timeout`,
   `lock_timeout`).
2. When a claim of one row still stops, that row's asset is **parked**: a row
   in `dash_dirty_parked` (tenant, asset, attempts, reason, parked and retry
   times). The queue skips the asset's marks and the rest drains. Nothing is
   dropped: the marks stay in `dash_dirty_assets`.
   The findings without an asset have one mark of their own (the all-zero id),
   parked and retried like any other.
3. The reconcile controller retries each due parked asset on its own
   (`dash_process_parked`, up to 2 minutes, at most half of its tick). On
   success the marks are processed and the asset is unparked; when it stops
   again it is parked again with one more attempt and a doubled delay
   (1 minute up to 6 hours).

Parked assets are counted in `openctem_dashboard_fact_parked_assets` (alert
`DashboardFactsParked`) and per organization in the `parked_assets` field of
the dashboard data status. Each park is logged as `dashboard facts: asset
parked` with the tenant, asset, attempts, retry time and reason. A "Rebuild
dashboard data" run recomputes parked assets too (with the run's longer
bound), but only the retry unparks them.

A slow asset was the cause of the first stuck queue: the same-issue check of
`dash_recompute_asset` joined findings on "primary OR member", which the
planner could only answer by scanning every finding of the tenant once per
linked finding (about 1.5 s per asset at 13.5k findings, 281 s for a claim of
115 assets). Each finding of a group is now read by its id (0.44 s for the
same claim), and the asset's findings are read with one index condition per
case (with an asset, or the findings without one).

Planning was the next cost: under the default plan cache mode PostgreSQL kept
choosing a custom plan for the recompute statement, so every call planned it
again. At 500k findings and 50k assets that was about 85 % of a claim (200
assets: 2.9 s with custom plans, 0.45 s with the generic plan, same facts
written). `dash_recompute_asset` and `compliance_posture_recompute` therefore
run with `plan_cache_mode = force_generic_plan` (migration
`dash_recompute_generic_plan`); a `CREATE OR REPLACE` of either function must
repeat that setting, which `TestDashboardRecomputeGenericPlan_DB` checks.

### Full runs: `dashboard-facts-reconcile` (every minute, up to 4 minutes a tick)

One run kind at a time per tenant, resumable across ticks (`run_kind`,
`run_cursor`, `run_drift` in `dash_fact_status`), in this order of urgency:

| Kind | When | Drift counted |
|---|---|---|
| in progress | a run that did not finish in the last tick | as its kind |
| `requested` | "Rebuild dashboard data" was asked after the last run started | yes |
| `initial` | the tenant's facts were never built (`rebuilt_at` NULL), e.g. after the upgrade or for a new organization | no (every fact is new) |
| `nightly` | the last run is older than 24 h (spread by when each tenant last ran) | yes |

Each step (`dash_fact_run_step`, 200 assets) calls `dash_reconcile_asset`,
which recomputes the asset and reports the fact rows it corrected as
**drift**, except when the asset had a pending mark (reason 1 or 16) before
or after the recompute (the queue had not reached it yet) or an open finding
of the asset crossed an age band after the later of the last age-band
marking and the last full run (time alone moved it). The final step also
recomputes the findings without an asset and deletes facts of assets that no
longer exist (counted as drift), then records `rebuilt_at`, `reconciled_at`
and `last_drift`. Drift is fixed by the run and counted in
`openctem_dashboard_fact_drift_rows_total{kind}`; any drift is a bug (a write
path that bypassed the triggers, or a recompute error) and raises the
`DashboardFactsDrift` alert.

The same controller, once a day:

- marks crossed age bands per tenant (`dash_mark_aged_assets` from the last
  marking, or the last full run, to now);
- keeps the F2 partitions with `dash_asset_day_maintain()`: creates the next
  24 months and drops the partitions that end before the 13-month history
  window (retention); rows of a month that sat in the default partition are
  deleted and their assets marked, since F2 is derived and the queue writes
  them again into the new partition. The function is `SECURITY DEFINER` (the
  API role has no DDL right), takes no input, runs with `search_path`
  `pg_catalog, pg_temp` and schema-qualified names, waits at most 5 s for a
  lock, and is executable by neither `PUBLIC` nor the console role (see
  [database roles](../deployment/database-roles.md)). It stays in the
  controller rather than in migrations so installations that upgrade rarely
  keep their partitions and retention without a release.

### Daily snapshot

F2 derives the past from what a finding looks like today, so a changed priority or a moved asset
redraws it, and deadlines, owners and memberships have no past at all. `dash_open_day` stores the
figures on the day itself ([spec](../specs/dashboard-daily-snapshot.md)). No widget reads it yet.

**The figures start on the day of the upgrade.** Earlier days cannot be filled in. A day on which the
platform did not run has no rows: it is missing, not zero.

| Column | Meaning |
|---|---|
| `tenant_id`, `day`, `subject_kind`, `subject_id`, `priority_class` | the key. `day` is the UTC day. Kinds: `organization`, `business_service`, `business_unit`, `no_business_service`, `no_business_unit` (all-zero `subject_id` but for a service or unit). Every subject has all five classes, zeros included |
| `open_count`, `overdue`, `no_deadline`, `reachable`, `kev` | the open lens of F1; overdue is `breached`, no deadline is `none` |
| `oldest_open_days` | whole days since the first detection of the oldest open finding, read from the findings; NULL when none is open |
| `assets`, `assets_with_owner` | of the subject, the same on its five rows: never add them up. Only a **primary or secondary** owner counts, a user or a group, while the data quality scorecard counts one in any role |
| `taken_at` | when it was counted |

- Written by the `dashboard-day-snapshot` controller
  (`internal/infra/controller/dashboard_day_snapshot.go`), every 10 minutes and one replica at a
  time, for the organizations that are due: once when the day starts, and once more in its last hour,
  which replaces the first and is the day's close. An organization whose facts are not built yet is
  not due.
- One organization is one transaction with a statement limit of 2 minutes. One that fails is logged
  and stays due; the next tick starts after the organization served last.
- The counts use the read predicates of the widgets (`baseWhere`, `assetWhere`, `findingWhere`), so
  a change of those rules applies from that day on, never backwards.
- Subjects overlap (an asset can be in several services): never add subjects up. A deleted service or
  unit keeps its past days.
- Retention is that of F2 (`dash_history_start()`), applied when the organization's next day is
  written; deleting the organization removes its rows.
- The rows cover the whole organization. A reader must not show them to a viewer with a limited data
  scope or on a dashboard published for a part of the organization.

### Metrics and alerts

| Metric | Meaning |
|---|---|
| `openctem_dashboard_fact_lag_seconds` (histogram) | per claimed batch, the age of its oldest mark: write to fact (target p95 < 2 min) |
| `openctem_dashboard_fact_queue_depth` | unprocessed marks, all tenants |
| `openctem_dashboard_fact_queue_oldest_seconds` | age of the oldest unprocessed mark (0 = empty) |
| `openctem_dashboard_fact_drift_rows_total{kind}` | fact rows corrected without a change mark (`requested`, `nightly`) |
| `openctem_dashboard_fact_runs_total{kind}` | completed full runs |
| `openctem_dashboard_fact_batch_stops_total{reason}` | claims stopped at their bound and rolled back (`statement_timeout`, `lock_timeout`) |
| `openctem_dashboard_fact_parks_total{reason}` | assets parked, or parked again after a failed retry |
| `openctem_dashboard_fact_parked_assets` | assets parked now, all tenants |
| `openctem_dashboard_fact_parked_oldest_seconds` | how long the longest parked asset has been parked (0 = none) |

The queue depth and oldest-mark gauges count only the marks the queue can
claim; parked assets have their own gauges.

Alerts `DashboardFactsLagging` (oldest mark over 10 minutes for 15 minutes),
`DashboardFactsParked` (an asset parked for 30 minutes) and
`DashboardFactsDrift` (any drift in a day); runbooks in
`docs/operations/monitoring.md`. No metric carries a tenant label.

### "Rebuild dashboard data"

| Route | Who | Effect |
|---|---|---|
| `GET /api/v1/dashboard-data/` | owner or administrator of the organization | status: `rebuilt_at`, `reconciled_at`, `last_drift`, `rebuild_requested_at`, `running`, `pending`, `queue_depth`, `parked_assets`, `next_rebuild_at` |
| `POST /api/v1/dashboard-data/rebuild` | owner or administrator | records a rebuild request (202); the reconcile controller runs it as a `requested` run |
| `GET /api/v1/admin/tenants/{tenantId}/dashboard-data` | any console administrator | the same status for one organization |
| `POST /api/v1/admin/tenants/{tenantId}/dashboard-data/rebuild` | console `ops_admin` or `super_admin` | the same request, on the path organization (admin audit `organization.dashboard_data_rebuild`) |

- One accepted request per organization per hour, whoever asks: the check
  and the write are one statement on `dash_fact_status.rebuild_requested_at`,
  so concurrent requests cannot both pass, and the console shares the
  organization's limit. A refused request answers 429 with `Retry-After`.
- Every accepted request writes `dashboard_data.rebuild_requested` to the
  organization's audit log, with `origin` = `organization` or `console`.
- No step-up: the action recomputes derived data and changes no identity,
  privilege or trust (the step-up rule in
  `docs/architecture/step-up-reauth.md` and the console's write inventory).
- Threat model: the tenant comes from the session (or the console path
  organization, after the console checked it exists), never from the body;
  every statement filters on it; the response holds times and counts only.
  The worst a caller with the permission can do is one full recompute of
  their own organization per hour; the run is batched (200 assets per short
  transaction) and time-boxed per tick.

Key files: `migrations/002963_dashboard_facts_maintainer.up.sql`,
`internal/infra/postgres/dashboard_facts_maintainer.go`,
`internal/infra/controller/dashboard_facts.go`,
`internal/app/dashboard/facts/service.go`,
`internal/infra/http/handler/dashboard_facts_handler.go`,
`pkg/domain/dashboardfact/`.

## Drill-downs and refusals

- A figure opens the list built from the filter it is counted with, so the
  list total equals the figure. The targets live in one table,
  `web/src/features/dashboard/lib/drill.ts`: open P0 / P1
  (`/findings?state=open&priority_class=…`), SLA breached
  (`/findings?state=open&sla_status=overdue,exceeded`), validation coverage
  (`/validation`). The Executive P0, P1 and SLA tiles and the Executive
  top-risk rows (the finding) use them. A stored dashboard's widget gets its
  link from the server (`drillHref` in
  `internal/app/dashboard/widgets/compute.go`), built from the widget's own
  filter; a filter the findings list cannot express exactly gives no link
  rather than a link to a wider list.
- A 403 on organization-only figures (`/dashboard/program-metrics`,
  `/ctem-cycles/metrics/trend`) carries
  `details.any_of = ["dashboards:org:view", "dashboards:org:manage"]`. The web
  tells three cases apart (`web/src/lib/api/access-state.ts`): a missing
  permission ("You do not have access", naming the grant, no Retry), a
  switched-off module (`MODULE_NOT_ENABLED`) and a failure (message and
  Retry). The shared `ErrorState` does this for every page; the dashboard's
  CTEM maturity card is left out for a viewer without the grant.

## Dashboard home (web)

`/` renders every stored dashboard with one renderer: each widget of the
layout is drawn from the dashboard's snapshot (`GET …/{id}/data`) in the
widget kit's frame, with its own error boundary.

- **Landing**: the dashboard the viewer last chose (kept in their browser
  while it still exists and they can still read it), else their own default,
  else the organization default, else the first organization dashboard, else
  their first own dashboard. A person with no dashboard at all (none of their
  own, none from the organization) gets a personal copy of the CTEM
  template, created once and computed for their own access, with a hint to
  customize it or choose another template.
- **New layout offer**: a personal copy of a template (three or more of its
  `w_ct*` / `w_ex*` / `w_as*` / `w_pr*` / `w_tr*` widget ids) is offered the
  template's changes. When it lacks some of the template's widgets (by
  metric) the hint names them: "Add them to this dashboard" (each missing
  widget is inserted where the template has it: a single figure after its
  predecessor, a larger widget before its successor; every existing widget
  keeps its place, size and settings, and the layout is saved). When it has
  them all but the template's widgets (matched by id) are in another order or
  of another size, the hint says the layout has a new arrangement. Both offer
  "Switch to the new layout" (adds a fresh copy of the template under a name
  the person does not already use, e.g. "CTEM (new layout)", and opens it;
  the old dashboard is kept), or dismiss. A widget of the person's own
  between template widgets is not a rearrangement. Nothing changes until the
  viewer chooses; the dismissal is kept in the browser per layout version
  (`LAYOUT_HINT_VERSION` in `layout-hint.ts`). No request is made for the
  hint, and organization dashboards never show it.
- **Templates** are typed widget configs in
  `web/src/features/dashboards/templates.json`, in reading order (the grid
  places widgets in that order without back-filling, so the order is the
  layout). There is one template per persona; each answers its persona's
  weekly questions top to bottom (status figures, then the trend, then what
  to act on, then breakdowns). The picker lists them in this order:
  - CTEM (first-visit default, everyone): key figures; the five
    CTEM stages; fix next beside new vs fixed (90 days); levers; attack paths
    beside open exposure by priority (90 days); new on the attack surface
    (7 days) beside emerging threats affecting you.
  - Executive (leadership): key figures; the posture grade beside open
    exposure by priority over 12 months; weekly brief; attack paths beside
    new vs fixed (12 months); time to fix by priority beside emerging
    threats; remediation campaign progress beside accepted risks ending.
  - Security program (program lead): within SLA, P0-P1 open, KEV open and
    time to fix; SLA at risk; new vs fixed beside open by age; closure
    quality (30 days) beside accepted risks ending.
  - Remediation (remediation owner, engineering lead): within SLA, open past
    SLA, P0-P1 open and KEV open; SLA at risk beside fix next; new vs fixed
    beside time to fix by priority; campaign progress beside accepted risks
    ending.
  - Triage (analyst): P0-P1 open, KEV open, open findings and within SLA;
    fix next; new vs fixed per day beside open by age; open findings by
    source beside closure quality (7 days, with the Ready to close backlog).
  - Code security (AppSec; sources `sast`, `sca`, `secret`, `iac`,
    `container`): open code findings, exposed secrets, KEV in dependencies
    and code findings within SLA; code findings by scan type beside their
    age; by severity beside by SLA state.
  - Attack surface: discovery coverage, crown jewels exposed, open external
    findings (`easm`, `dast`) and KEV open; posture beside attack paths; fix
    next; new on the attack surface (30 days) beside certificate expiry.
  - Threat intel: KEV open, KEV and reachable, crown jewels exposed and
    P0-P1 open; attack paths beside fix next; emerging threats beside KEV
    by priority; KEV by SLA state beside KEV by source.
  - Platform operations: key figures; the exposure flow (30 days: what each
    source sent and what became of it); sensors by state beside false
    positives by tool; open findings by source beside new on the attack
    surface (7 days).
  - Compliance and audit: within SLA, open past SLA, time to fix and P0-P1
    open; new vs fixed over 12 months; SLA at risk; compliance benchmarks
    beside accepted risks ending; closure quality (90 days) beside open
    findings by SLA state.
  A widget whose filter narrows its metric (code findings, past SLA,
  external, KEV and reachable) has its own title (`title_key` in the
  template, `dashboards.template.<key>.widget.<title_key>`), stored in the
  reader's language when the template is copied. The picker counts the
  widgets the organization can show: a metric the widget catalog leaves out
  (its module is off) is hidden on the dashboard, so the card says "N widgets
  (M hidden: their module is off)", and a template with nothing to show is
  not offered. Known gaps (no metric yet): a code findings trend and a code
  fix list (the daily and rank facts have no source), CI gate verdicts, scan
  run outcomes and retest outcomes.
- **Template layout rules** (`web/src/features/dashboards/template-rules.ts`,
  checked for every template by `__tests__/template-layouts.test.ts`):
  - Four columns; each visualization has a fixed set of sizes: single
    figures 3x1 (in runs of four), the key figures strip, levers and brief
    12x1, bar lists 6x1, charts 6x2 or 12x2, heatmap, posture and attack
    paths 6x2, lists 6x2 or 12x3, the flow and tables 12x4, the CTEM stage
    row 12x1.
  - Rows are full at four columns, hold one height and one height band
    (single figures, short bar lists, charts and half-width lists, or a
    full-width widget alone): rows grow to their tallest widget, so a bar list beside a
    chart would stretch into blank space. No hole at two columns or on a
    phone.
  - Sections in order: headline figures first (strip or four figures), the
    hero visual (flow, stage row, posture or a full-width chart), what to
    act on (levers, brief, lists, attack paths) and trends (one rank, so
    Fix next reads beside the new-versus-fixed chart), then breakdowns.
  - At most ten widgets; never the same metric, grouping and filter twice;
    never two widgets with the same figures (the strip and a single figure
    it carries, the brief and the levers, the flow and intake or the loop).
  - The phone shows the template order; single figures pair up.
  - Module-gated widgets go only in a template whose persona needs the
    module (posture, emerging threats, the sensor fleet), and they are at
    most half of a template's widgets (`templates_test.go`).
  - A full-width widget with no figure yet takes one row; a narrower one
    keeps its row height with its message centred, so no hole opens beside
    a taller neighbour.
  `/dashboards` lists the person's own dashboards in the shared table
  (name with the default star, widgets, columns, last change; the name and
  the row open the dashboard, the row menu holds Customize, Edit details,
  Set as my default and Delete; a failed read shows the error state with
  Retry, on `/` too), with New dashboard (blank) in the header and the templates below
  it. "Use template" copies one into a personal dashboard; the copy is a
  stored dashboard like any other. Stored
  dashboards are never rearranged when a template changes: copies get the
  new layout offer above.
  `server/pkg/domain/dashboard/templates_test.go` parses every template widget
  with the server's spec validation, so a template is never refused on save.
  The default CTEM template opens on the key figures strip and the stage
  row (`ctem.loop`), then Fix next at half width beside new versus fixed;
  the exposure flow is not in it (the stage row carries the stages), and a
  copy of the earlier default is offered the new layout (hint version 9:
  emerging threats replaced certificate expiry in CTEM).
  Names and descriptions are in the `dashboards` i18n namespace.
- **Widget titles**: a widget without a title of its own shows the metric's
  name, followed by "by <dimension>" when it groups by something other than
  the metric's default ("Open findings by SLA state"), so two widgets of one
  metric are told apart.
- **Switcher**: the dashboard's name is the switcher: a chevron button right
  after the page title (outside the heading; its accessible name is "Switch
  dashboard: <name>") opens one menu with "Organization" (shown only with
  `dashboards:org:view` or `dashboards:org:manage`; without them the list is
  never requested) and "Mine", search above eight entries, New and Manage.
- **Scope badge**: "Organization-wide" or "Your scope", from the response's
  `scope`; drill-downs open lists in the viewer's own access.
- **Toolbar**: at the end of the title row at every width: Customize (from
  640px; an item of More below it), an icon-only Refresh now and an icon-only
  More menu (accessible names; 44px touch targets on a phone). The refresh
  schedule is a submenu of More at every width. The dashboard description is
  hidden on a phone.
- **Freshness line**: one muted line under the dashboard's name with three
  items, "Your scope", "Updated 2m ago" and "Next in 58m" (narrow relative
  times, full dates on hover); below 640px, where it shares the title row with
  Refresh now and More, it never wraps: the next refresh and "Refreshed on
  request only" are visually left out (a screen reader still reads them) and
  a long scope label is shortened before the time, so the header keeps its
  height as the minutes tick; a status line appears under it only when the
  figures are stale, the last refresh failed, or the data is being built for
  the first time. Refresh now answers a 429 with a message. The schedule
  submenu is offered to the owner of a personal dashboard or a manager of an
  organization dashboard (the server checks both).
- **Actions**: Customize (personal), Duplicate to mine (organization), Set as
  default (personal; organization for managers), Delete (personal).
- **Customize** (owner of a personal dashboard; `dashboards:org:manage` for
  an organization dashboard, saved through `PUT /organization/dashboards/{id}`):
  - *Add widget* opens the gallery: the catalog by goal (Exposure,
    Remediation and SLA, Threat intel) plus Advanced (Note), searchable by
    name and definition. Each card shows a live preview from
    `POST /me/dashboards/widget-preview`, in the editor's own scope; at most
    12 previews load per opening, lazily as cards scroll into view, and the
    server limits previews per person (burst 24, then one every 2 s).
  - The config panel edits metric, filters (chips per dimension value; KEV
    and reachable as any / yes / no), group-by, time range and comparison
    (not for lists), the visualization (only those valid for the shape, the
    default marked; a change of group-by keeps a visualization that still
    fits), a target for single figures, and the title (empty: the
    translated name). A live preview (debounced) sits on top.
  - The grid: drag by the handle, or focus a widget and use the arrow keys to
    move it, Shift and the arrow keys to resize it (whole columns, 1 to 6
    rows), Enter to configure, D to duplicate and Delete to remove (with
    Undo). Ctrl/Cmd+Z and Ctrl/Cmd+Shift+Z undo and redo within the session;
    every change is announced to screen readers. Save stores the layout;
    Cancel drops the session. Every way out with unsaved changes asks first:
    Cancel, a link, the browser's Back, closing the tab (the shared
    `LeaveGuard`), and choosing another dashboard. The editor keeps the copy
    it opened with, whatever another tab does meanwhile.
  - Each widget's header holds only the drag handle, the title (truncated,
    full name on hover), Configure and a More menu with Move earlier / later,
    Narrower / Wider, Shorter / Taller, Duplicate and, after a separator,
    Remove (each with its key shown). Duplicate and Remove also show inline
    when the widget itself is at least 22rem wide (a container query on the
    widget, not the viewport). The header never outgrows its widget.
  - On a phone (below 640px) the editor is a single-column list of those
    headers (44px targets), without previews.
  - Moved widgets keep their stored figures; new or changed widgets show
    their preview, or "Figures appear after you save".
- Widget states map from the server: `building` → no data yet, `not_measured`
  and `unsupported` → not measured with the reason, an empty list or series →
  nothing to show, a result without its payload → error; a null figure is
  never drawn as 0. Names, definitions and dimension values are in the
  `dashboards` i18n namespace (en and vi).

### Translation and accessibility checks

- `web/src/features/dashboards/__tests__/i18n-completeness.test.tsx`: every
  `dashboards.*` / `dashboardKit.*` key the dashboard surfaces use exists in
  en and vi; every metric, dimension value, visualization, range, schedule,
  reason and template is named; Vietnamese text is not a copy of the English;
  no display text is hard-coded in the components (JSX text and literal
  `aria-label` / `placeholder` / `title` / `alt`); every template rendered in
  Vietnamese shows no English message.
- `server/pkg/domain/dashboard/templates_test.go`: every catalog metric has a
  name and definition in both web dictionaries; every template widget passes
  the server's spec validation; every persona has a template, every catalog
  metric is on a template (`ingest.intake` through the exposure flow), no
  template reads optional modules for more than half its widgets, and every
  template and widget title is named in both languages.
- `web/src/features/dashboards/__tests__/a11y.test.tsx`: axe-core on a
  dashboard with every result shape, on the editor and on the gallery
  (colour contrast is left to the browser suite).
- `web/e2e/specs/22-dashboard-home.spec.ts`: `/` at 390 and 1440 px in light
  and dark: widgets render, no horizontal scroll on a phone, no serious or
  critical axe violation inside `main` (chart canvases excluded), a
  screenshot of each combination attached to the report; the editor's
  keyboard move and undo.

## Widget kit (web)

`web/src/components/dashboard-kit/` is what every dashboard widget renders
with (the `/` dashboard and the editor's previews).

### Frame and states

`WidgetFrame` is a `<section>` labelled by the widget title, with an optional
definition popover ("How this is counted") and a freshness footer ("Updated 5
minutes ago", the absolute time on hover). Each frame is its own React error
boundary: a render error in one widget shows "Couldn't load these figures"
with Retry in that widget, and the rest of the dashboard keeps working.

| State | Shows |
|---|---|
| `loading` | a skeleton shaped like the visualization (stat, chart, list, grid, stages), fixed height |
| `ready` | the figures and the freshness footer |
| `stale` | the figures, "Stale · 2 hr" and Refresh; `isStale()` is true past twice the refresh interval or after a failed refresh |
| `no_data_yet` | the one compact empty state: "No data yet", what will appear and a next-step link (same-origin paths only); one grid row (see "Empty and unmeasured widgets") |
| `no_results` | "Nothing matches these filters" and Clear filters |
| `not_measured` | "—" and the reason, grey; never a number and never a good colour |
| `no_access` | the missing permission named from the 403's `details.any_of`, no Retry |
| `module_off` | the module's name and, for administrators, a settings link |
| `error` | "Couldn't load these figures" and Retry for this widget only |
| `partial` | the figures that loaded and a notice naming what is missing |
| `scope_changed` | "Your access changed. Updating these figures." while it recomputes |

`stateFromError()` maps an API error to `no_access`, `module_off` or `error`
with the same rules as the shared error state.

### Result shapes and visualizations

The kit draws the widget result shapes (`types.ts`): `scalar`, `ratio`,
`duration`, `category`, `time_series`, `matrix`, `items`, `stages`, `paths`,
`flow`, `intake`. A null
figure means not measured and is never drawn as 0.

| Visualization | Shapes | Notes |
|---|---|---|
| `StatViz` | scalar, ratio, duration | value, change against the previous period with its base ("+15 vs 41 previous period"), a labelled sparkline (first and last bucket's value and date printed under the line, one sentence for screen readers; nothing with fewer than two points), target chip |
| `ProgressViz` | ratio | a meter against the target, with the target tick |
| `BarViz` | category | one bar per key or one stacked bar with shares; values printed |
| `ColumnViz` | time_series (flows) | stacked columns per bucket |
| `AreaLineViz` | time_series (stocks) | stacked area or lines, markers for scoring changes |
| `DivergingViz` | time_series with `opened` / `fixed` | opened up, fixed down, the net in words |
| `HeatmapViz` | matrix | every value printed, shaded on the sequential ramp, with a Fewer-More scale and the maximum; column headers wrap rather than truncate; severity rows carry their severity dot |
| `LoopViz` | stages | the CTEM loop as an ordered list (`<ol>`); each stage's figure and second figure link to their lists, its state is an icon and words in a pill (never a coloured stripe; cards keep one neutral border), unmeasured stages show "—" with the reason; the focus stage is `aria-current="step"` and marked "Act here" with the brand accent (`--brand`, the only use of it) |
| `PathsViz` | paths | reachable crown jewels (linked to the attack paths) and the top ones with the entry points reaching them; "none designated" and "none reachable" are different states |
| `ItemsViz` | items | rows with priority, KEV, asset and due time, and "View all" |
| `ItemsTable` | items (`viz: table`) | the embedded findings table: Priority, Finding (title link, asset line, KEV chip), Severity and SLA columns (Severity and SLA hidden at phone width, the table scrolls sideways), a read-only chip row with the list's filter, the count in the caption, and a footer "Top n of total" with "Open in Findings" |
| `ExposureFlowViz` | flow | sources (with health in words and line style), received to new or reopened to actionable, three concentric rings read from the outside in (`FlowRings` in `flow-rings.tsx`): findings received by source, new or reopened by source (each source's `created + reopened`, so the middle ring sums to the funnel's new or reopened), actionable findings by priority class (at most four arcs); a scoped read draws the actionable ring alone. Each segment is a focusable link with a sentence (name, count, share of its ring), round caps with a fixed visible gap, the largest centred at the bottom, a minimum sweep so a small part stays visible, a muted track under every ring; the centre is the count the inner arcs sum to. A source keeps one colour (its categorical slot, by its place in the read) on its ranked row and both arcs; focusing a source (row or either arc) lights its row, both arcs and its wire, a funnel figure lights its whole ring (a ring-key glyph beside each funnel label says which), a lit segment is a little thicker with a soft glow in its own colour. The rings draw in once (none under reduced motion); a phone shows the same rings small beside the headline, decorative (a tap explains, the figures under them are the links), the five stages (the focus stage filled with the accent), outcomes (open with its severity split, past SLA, in progress, closed in the period); wires are SVG paths between measured rows, width by volume; the layout follows the widget's own width (see "Connected visuals: layout bands") |
| `IntakeViz` | intake | the connector panel (each source's icon, tool, receipts, health, count, wired into one summary that shows the hovered source), the noise bar (new or reopened, merged, suppressed, not stored; each legend value opens the receipts), the false-positive row, and the per-source table |

Rules every visualization follows:

- **Change and target are never colour alone.** The change is signed text
  with an arrow and "vs previous period"; its colour comes from the figure's
  polarity (`down_good` for open counts, `up_good` for shares within SLA) and
  a screen reader hears "better" or "worse". The target chip carries an icon
  and words (on target, close to target, off target, not measured).
- **Table view.** Every chart has a "Show table" toggle with the exact figures.
- **Named figure.** A chart is a `role="figure"` named by one sentence: a
  series chart by its first and last bucket and latest values, the diverging
  chart by its net, a bar chart by its largest rows, a heatmap by its peak
  cell. The metric's definition comes from the same registry key as the
  frame's "How this is counted" popover.
- **Phone.** Plots are 180px tall below 640px (220px above). A four-column
  dashboard is two columns on a phone: single-figure tiles (one column, one
  row) sit two abreast and every other widget takes the full row; rows fit
  their content (the stored height applies from 640px). Widget
  titles wrap to two lines, and the per-widget "Updated" footer is hidden
  unless the widget is stale (the dashboard's meta line carries the time).
- **Drill-down.** A mark, row or stage opens its list through a drill builder.
  The path is reduced to a same-origin path (`safeInternalHref`); anything else
  renders as plain text, so a server-supplied path cannot leave the app.
- **One axis, fixed order.** Ordinal keys (severity, priority, age band) keep
  their order; other categories take the categorical slots in their order and
  fold past eight into "Other". Colour follows the entity, never its rank.
- **Motion.** Charts do not animate when the system asks for reduced motion.
- **Connected visuals** (`flow-parts.tsx`, used by the exposure flow and the
  intake): hover, keyboard focus or a first tap lights an element and its
  path and dims the rest to 30 %; a tooltip (`role="tooltip"`, referenced by
  `aria-describedby` while open) gives the title, two or three figures, the
  definition and a link to the same list as the figure; Escape, moving the
  pointer out or moving focus out closes it; the second tap on touch follows
  the link. A healthy source's wire, and every outcome wire with a figure,
  carries a travelling light (a short
  bright dash, a CSS animation of `stroke-dashoffset` only, so no layout per
  frame); its speed follows the findings received on a log scale
  (`flowDuration`, 3.2 s per cycle for the smallest to 1.1 s for the
  largest), and a wire with nothing received is a thin dashed still line.
  The lights stop off screen and in a hidden tab (`FlowWireLayer`, an
  `IntersectionObserver` and `visibilitychange` set `data-flow-paused`) and
  are not drawn at all under reduced motion or `data-motion="off"`; width,
  line style and the row's figure carry everything the motion repeats.
  Stale is a dotted amber line and failed a dotted red line, still, and the
  row says so in words.
- **Source wires.** Every shown source row has a wire, by tool and by
  instance (`sourceWires` in `source-view.tsx`, shared by both widgets). A
  wire always carries the findings the row sent, the only thing that enters
  the findings funnel: ranked by assets, a discovery source's bar shows its
  assets while its wire stays thin and dashed, and a line under the
  switchers says that the lines carry findings only. Rows behind "Show all"
  have no wire.
- **Receipt list.** `/findings/imports` lists the receipts with the filters
  of the figure that opened it (`origin`, `tool`, `since`, removable chips)
  and the API's totals of the filter above the list, so the totals equal
  the dashboard figure.

`web/src/lib/format-metric.ts` formats the figures in the viewer's locale:
grouped counts, compact from 10 000, percentages with one decimal below 10 %,
durations in the largest sensible unit, relative times.

### Connected visuals: layout bands

The exposure flow and the intake panel lay themselves out on the widget's
own width, never the viewport: a widget sits in grid cells of any size (a
1-of-4 cell on a wide screen is narrower than a phone). The layout is CSS
container queries on the visual; the same widths decide in code
(`flowBand` in `flow-parts.tsx`, `FLOW_MID` 660 px and `FLOW_WIDE` 900 px of
the visual's width) which wires exist, so a wire is drawn only when both of
its ends sit side by side, and the rows it joins exist before it is measured.

| Band (visual width) | Exposure flow | Intake panel |
|---|---|---|
| narrow, under 660 px | one column in reading order: the first three sources and "N more", the received to actionable figures, the ring (at most 18 rem, 78 % of the width), the stages (three then two per row under 420 px, five in a row above), the outcomes; no wires | under 560 px: sources, then the summary; the health note under each source's name; no wires |
| mid, 660 to 899 px | the first three sources in one row above; the core (figures, ring, stages) beside the outcomes, wires from the ring to the outcomes | from 560 px (`INTAKE_SIDE`, a full-width card in a 1024 px window): the source rows in a dashed frame at a fixed 20 rem at the left edge, so each row (kind icon, name, kind chip, figure, bar) is one unit and its figure never drifts from its name; the summary in a dashed frame at the right edge (`clamp(13rem, 22cqi, 18rem)`); the curves take every pixel between (`minmax(2.5rem, 1fr)`) and grow with the card |
| wide, 900 px and more (a full-width card from a 1280 px window with the sidebar open) | three columns that fill the card: sources flush with the left padding at a reading width (`clamp(16rem, 24cqi, 19rem)`, so a source's name, kind and figure fit and its status wraps under it, never cut off), outcomes flush with the right padding (`clamp(13rem, 17cqi, 16rem)`), each source row and each outcome framed on its own by the logo corners (a bracket in the strong border colour top left and bottom right on the card surface, corners rounded like the buttons, `framed-figure.ts`, on every band; while something is overdue, Past SLA is mirrored, top right and bottom left, red like its number; the ring has no frame), an outcome's label above its figure, the core taking every pixel between (`minmax(0, 1fr)`); the rings grow with the core and the wires span the rest, from each source's frame to the outer ring and from the ring to each outcome's frame | same as mid |

The rings are `clamp(15rem, min(100% - 6rem, 34cqi), 30rem)` from the mid
band (at least 6 rem left in the core for the wires; about 310 px in a
1280 px window, 480 px at 1920) and their centre figure scales with the
rings (`clamp(1.75rem, 12cqi, 3.5rem)` of the rings' own width). Wires are
re-measured on every resize (`useWireAnchors`, a `ResizeObserver`), from a
row's right edge (the sources box edge) to the outer ring's edge, and from
there to the outcome's or summary's left edge, so they always meet their ends; their width
is proportional to the volume (1 to 6 px of the largest, `wireWidth`). A
focused source's wire takes the source's own colour (as its row and arcs)
and is the only wire with a glow (`focusGlow`, shared with the ring
segments). The DOM order is the reading and focus
order in every band (no visual reordering). The noise and per-source panels
of the intake widget sit side by side from 1100 px of widget width.

Both widgets draw their sources with the same pieces (`source-view.tsx` and
`RankedBars`): rank by findings or assets and group by tool or by instance
(one remembered view for both), an instance row listing the tools it ran
under its name (instance, then tools), a discovery tool with assets but no
findings showing its assets ("412 assets") instead of 0 and ordered by them,
and healthy sources with nothing in the period folded into "+N sources with
nothing in 30 days". The intake's per-source table adds an Assets column
when a source reported assets.

Widget titles are `h2` (the page title is the `h1`), so the sections inside a
widget (`h3`) keep the heading order.

Tests: `dashboard-kit/__tests__/exposure-flow.test.tsx` (band thresholds, the
container query classes use the same widths, the health note sits on its
row, ring geometry and focus), `e2e/specs/52-dashboard-flow-layout.spec.ts`
(at card widths 480, 720, 900, 960, 1200, 1440, 1600 and 1920 px: no
sideways scroll, no overlapping columns, the rings inside their column, no
wires on one column, every wire starts within 96 px of its source label; on
a wide card the sources column is 240 to 310 px with no text cut off, every
source wire runs from the sources box to the outer ring and every outcome
wire ends at its outcome).

### Chart palettes

`web/src/lib/chart-palette.json` is the source; `src/styles/theme.css`
carries the same values as `--viz-*` tokens for light and dark (each mode has
its own validated steps), and components colour marks with those variables.

| Palette | Use |
|---|---|
| severity (`--viz-sev-*`) | severities and priority classes (P0 = critical colour) |
| categorical (`--viz-cat-1` .. `8`, `--viz-cat-other`) | any other series, in fixed order |
| diverging (`--viz-div-opened`, `--viz-div-fixed`) | flow pairs |
| sequential (`--viz-seq-1` .. `5`, with `--viz-seq-ink-*`) | heatmap shading and the text printed on it |
| ink (`--viz-ink`, `--viz-ink-weak`) | a chart of one measure: neutral ink for the bar or fill, the weak step for its track. Teal never encodes data. `--good` and `--bad` colour a delta by outcome, not direction |

Status colours (good, warning, critical, unmeasured) stay the semantic
`success` / `warning` / `destructive` / muted tokens and always come with an
icon and a label.

`npm run check:palette` (`web/scripts/check-palette.mjs`) validates every
palette against its mode's card surface: adjacent-pair separation under
protanopia and deuteranopia (OKLab ΔE ≥ 8, 6-8 only with secondary encoding),
normal-vision separation (≥ 15), chroma, lightness band, contrast, monotone
sequential steps with readable ink, the accent band (no data colour at OKLCH
hue 165-200, which belongs to the brand teal that marks where to act), and
that the theme tokens equal the JSON. The dark card surface is the brand's
ink-derived `#0F1D33`.
A unit test (`dashboard-kit/__tests__/palette.test.ts`) runs the same check in
CI. Two documented relaxations, both covered by the table view and labels:
some light-mode marks are below 3:1 against white, and the dark severity
orange and yellow sit above the dark lightness band (a red-orange-yellow
ramp cannot separate inside it), so severity is always labelled and kept in
order.

Key files: `web/src/components/dashboard-kit/`, `web/src/lib/chart-palette.{json,ts}`,
`web/src/lib/format-metric.ts`, `web/scripts/check-palette.mjs`, translations in
`web/src/lib/i18n/dictionaries/{en,vi}/dashboardKit.json`.
