# Out of scope: the stored state

An asset that is not the organization's, retired or archived, and everything attached to it, is meant to stay out of the
default views and figures. An asset that only must not be scanned stays in them, with a label. This page describes the
state behind that. The decisions are in [RFC-054 §23](../rfcs/RFC-054-scope-model.md), the requirements in the
[spec](../specs/out-of-scope.md); closing findings for good is RFC-054 §20.

## Status

| Part | State |
|---|---|
| Flag on assets, findings and exposures; reconciler; audit | Shipped |
| Findings list, stats, groups, quick views, CVE views, export and query language; console switch, badge and notes | Shipped |
| Findings figures of dashboards, the executive summary, program and cycle metrics, risk snapshots | Shipped |
| Asset inventory, its counts and the query language | Shipped |
| Asset figures of dashboards, the attack surface overview and attack paths | Shipped |
| Exposure lists and counts; open exposures, top risks and changes on the attack surface page | Planned |
| SLA clocks, notifications, work queues, gate, related objects | Planned |

Until then, deadlines of findings on hidden assets keep running and can send notices, and approval requests for them
stay in their queue and can expire. Exposures of hidden assets are still listed and counted. All three change in the next
version.

## When an asset is out of scope

| Reason | `out_of_scope_kind` | Hides |
|---|---|---|
| A `not_ours` exclusion in effect, or the organization marked the asset not its own | `not_ours` | yes |
| A `retired` exclusion in effect | `retired` | yes |
| The asset is archived | `archived` | yes |
| Retired or archived, then proven to be in use | `retired_seen`, `archived_seen` | no |
| A `do_not_scan` exclusion in effect | `do_not_scan` | no |

Of several reasons one that hides is stored before one that does not, then the first of the table. "In effect" is active, approved and not past its end date, so a temporary
exclusion counts until it ends. Path, finding type and scanner exclusions never put an asset out of scope. The match
gives the same answer as the inventory's scope status (`TestScopeFlagMatchesInventory`).

**Which reasons hide** is decided in one place, the SQL function `out_of_scope_hides(kind)`. The triggers, the
reconciler and every query of assets ask it; the copies on findings and exposures store its answer. To change the rule,
write a migration that replaces its body and clears `scope_effect_state.applied_at`: the next pass corrects the copies,
and pages say "being applied" until then. `TestOutOfScopeRuleHasOnePlace` refuses a query that tests the reason column
for NULL instead, and `TestOutOfScopeRuleIsLive_DB` refuses the function in an index, a constraint or a generated
column, which would keep the old answer.

**Seen again.** An asset a person archived or retired may turn out to be in use. When there is proof of that from more
than a day after `hidden_since` (table below), the pass stores `archived_seen` or `retired_seen`: the asset and its findings are visible
again, findings the retired exclusion had closed are reopened, and the audit entry says so. Findings closed before
`scope_effects_cutover.seen_again_from` (the upgrade) wait until a person brings the asset back, so the first pass
changes no status, moves no ticket and sends no notice. The status, the exclusion and
every scan rule stay as the person left them. The day leaves room for the last scans before a machine was taken away.
The asset's Findings tab asks, and the inventory's bulk actions answer for many: Bring back (activate the asset, or end the exclusion) or Keep hidden
(`POST /api/v1/assets/bulk/keep-hidden`, `assets:write`, at most 100 assets, others than the caller's count as failed,
audited as `asset.kept_hidden`), which sets `hidden_kept_at` so that later sightings do not ask again. Hiding the asset
for another reason starts over. An address the platform archived as a provider's shared one is left to
[its own way back](provider-address-move.md).

Proof is evidence of use, never `assets.last_seen`, which every report that names the asset moves. The times are when the
source saw it, so a file counts with its own scan date (a file without any date counts as seen at its import). Once
asked, the question stays when the evidence is cleaned up. `scopeInUseSQL` is the one place that decides:

| Source | Moves `last_seen` | Proof of use | Read from |
|---|---|---|---|
| Scan, sensor report or CI report with a finding | yes | yes | `finding_source_records.last_seen_at` |
| Imported file with a finding | yes | yes, at the scan's date | same, and `assets.last_seen`, which carries the file's date |
| Vulnerability scanner connected through a sensor | yes | yes, at the date the scanner last saw the finding | `va_finding_keys.source_last_seen` |
| Web, certificate or port scan that got an answer | yes | yes | `asset_attribute_freshness` (`http`, `tls`, `ports`) |
| Coverage check that got an answer | no | yes | `asset_liveness.last_alive_at` |
| CI run on the repository, also without findings | with its report | yes | `ci_runs.created_at` |
| Subdomain, DNS, registration, network and certificate log lookups | yes | no | |
| Code host's repository list, inventory, program targets | yes | no | |
| Sync of another platform (channel `connector`) | yes | no: it carries the time of the sync | |
| A person's edit, the platform's own version matching | no | no | |

Two limits follow. An asset known only through a sync of another platform stays hidden, because the sync does not say
when the other platform saw it. A repository that a sensor scans outside CI without any finding stays hidden, because
nothing records that scan as use.

**Do not scan is normal work.** The rows stay in every list and figure, labeled "Do not scan" (`asset.out_of_scope_kind`),
deadlines run, and findings are assigned, announced, reported and ticketed. Nothing scans the asset, so a run never closes
its findings for not seeing them, even when the run mentions the asset (a scan of its parent domain).

## Columns

| Column | Meaning |
|---|---|
| `assets.out_of_scope_kind`, `assets.out_of_scope_since` | Why, and since when without a break. Both NULL when in scope. |
| `assets.hidden_since`, `assets.hidden_kept_at` | Since when it is archived or retired for its present reason; when a person said it stays hidden although it was seen again |
| `findings.asset_out_of_scope`, `exposure_events.asset_out_of_scope` | Whether the asset's reason hides, copied, so a list or a count needs one boolean |

Never write these columns, `hidden_kept_at` aside. The reconciler and two triggers are the only writers: `flag_new_out_of_scope_rows`
for new rows (once per statement: it looks up the assets of all new rows together and writes only rows of a hidden
one) and `copy_asset_out_of_scope` for a row that moves to another asset.

## The reconciler

`scope.Effects` (`internal/app/scope/effects.go`) runs for one organization after every exclusion change, ownership
decision and archive or unarchive, and every 5 minutes for every organization that may have something to do. A pass:

1. sets or clears the flag of assets, 1,000 per transaction (`SyncAssetFlags`), with one audit row per asset;
2. brings findings and exposures in line with their asset, 2,000 per table and direction per transaction
   (`SyncFlagCopies`);
3. closes and reopens findings as in RFC-054 §20.

Steps 1 and 2 run at most 50 transactions each; the next pass goes on. Rows are taken with `SKIP LOCKED`, so nobody's
edit waits, and the flag does not raise a finding's `row_version`, so an open editor still saves.
It does not move `updated_at` either: the two writers set `app.out_of_scope_flag_only` in their transaction, and the
`updated_at` triggers of the three tables skip an update that changes the flag under it. Any other update still counts.
The first passes after an upgrade flag what is already out of scope: there is no separate backfill.

A change made by a person goes on pass after pass until nothing is left; an end date that passes is seen by the next
scheduled run. The target is two minutes for 10,000 assets with 110,000 findings. Measured on a busy machine: 67 to 86
seconds to hide and 63 to 68 seconds to bring back; right after a database restart, 108 and 124 seconds.

`scope_effect_state` holds, per organization, when the last change was asked for, when the last pass that left nothing
to do started (scheduled ones included), and whether the last pass failed (`Effects.State`). A pass that leaves work
counts as a change still being applied, and so does everything until a first pass has finished: a page opened right
after an upgrade says that the change is being applied. An organization with no exclusion, ownership decision, archived
asset or mark is not visited by a pass and has no row. A failed pass leaves every flag at its last value, and the
`scope-effects` controller run counts as failed in the controller metrics.

**Switch.** `SCOPE_HIDE_OUT_OF_SCOPE=false` (operator, whole installation, read at start) makes every pass clear the
reasons that hide instead (the "Do not scan" label stays), within the first scheduled run. Closing for good (step 3) and
scanning do not depend on it.

The flag marks the asset for a dashboard recompute (`dash_dirty_assets`).

## What honours it

Rows of hidden assets are left out by default and reachable on request. The request parameter is the same
everywhere: `out_of_scope=exclude` (the default), `only` or `include`.

| Surface | How |
|---|---|
| `GET /findings`, `/stats`, `/groups`, `/quick-views`, `/export`, CVE views, bulk actions by filter, MCP `list_findings` | `vulnerability.WithFindingDefaults` adds `out_of_scope=exclude` unless the filter names `out_of_scope`, explicit ids (`id`) or a notification group |
| Query language, `findings` | a default filter: it applies unless the query names `out_of_scope` |
| Findings page | "Out of scope hidden: 15 archived, 4 retired" with Show; shown rows are dimmed and carry an "Out of scope" badge with the reason; a row of a do-not-scan asset is not dimmed and carries "Do not scan" |
| `GET /assets`, its document search, `/networks`, `/attention/summary`, saved views, MCP `list_assets` | `assetlist.WithAssetDefaults` adds `out_of_scope=exclude`; see below |
| `GET /assets/stats` | `out_of_scope`, `exclude` by default, so a count equals the list it opens |
| Asset figures of dashboards, the executive summary, program and cycle metrics, new daily risk snapshots, the attack surface overview, its score and attack paths | hidden assets left out. A stored day is never recomputed, so a trend may step on the day of the upgrade |
| `GET /assets/overview`, `/facets`, `/technologies` | hidden assets left out |
| Query language, `assets` | a default filter, as for `findings` |
| Inventory page | the same; the reason, or "Do not scan", stands beside the name; with a search on, "1 match is out of scope" |
| Finding page and drawer, opened by link | shown, with a note that it is kept but not counted |
| Dashboards and the executive summary | not in any findings figure; one line says how many are open and out of scope, with the list ([dashboards.md](dashboards.md)) |
| An asset's findings tab | always lists the asset's findings, with a note when the asset is out of scope |

While a change is still being applied, the findings list and the Scope page say "Applying your scope change", or that it
could not be applied yet, and the list is read again when it is done. They ask `GET /api/v1/scope/effects`
(`applying`, `failing`; `findings:read` or `assets:read`), every 3 seconds only while a change is being applied.

N is the list's own request with `out_of_scope=only`, so it is counted inside the caller's tenant, data scope and
campaign membership: hiding never tells a member about a finding they may not see. The same response carries the split,
`out_of_scope_reasons` (`{"archived": 15, "retired": 4}`), from the same WHERE. The page shows it only when it
accounts for every hidden row; otherwise it shows N alone.

**Polling clients** must send `out_of_scope=include`: a default poll by `updated_at` misses a finding that arrived while
its asset was hidden ([MCP server](mcp-server.md#polling-for-changes)).

**A filter that asks for them gets them.** On assets, `id`, `scope_status=excluded` and `monitoring_state=irrelevant` or
`out_of_scope` lift the default. `status=archived` and `attribution=rejected` add exactly those assets to the ones in
scope. Forms that add an exclusion or change scope match patterns on every asset in the caller's data scope, hidden or not.

**Fixed means a fix.** The Fixed state (`state=fixed`, `by_state.fixed`) leaves out findings that went away without
one (`ClosureReason.IsObsolete`: out of scope, asset or source gone, reclassified). They stay in Closed and All.

`TestAssetReadsDeclareOutOfScope` does the same for every count and filtered read of assets
(`out_of_scope_asset_surfaces.txt`). `TestFindingReadsDeclareOutOfScope` reads every query of findings and exposures in the server. A query must use the
flag, go through `WithFindingDefaults`, or be named in `internal/infra/postgres/testdata/out_of_scope_surfaces.txt`
with the reason it does neither. The lines marked `pending` are the figures and queues that still have to follow.

## Audit

`asset.out_of_scope` and `asset.back_in_scope`, one row per asset, name the reason before and after, the exclusions
that matched, whether an ownership decision caused it, and how many open and critical-tier findings the asset has.
`hidden` says whether the reason hides. Hiding an asset with an open critical-tier finding (critical, P0 or known
exploited) is high severity, any other move medium.

## Key files

- `internal/infra/postgres/scope_flags_repository.go`: the match, the flags, the copies, the audit rows
- `pkg/domain/scope/out_of_scope.go`: the kinds and the `out_of_scope` filter
- `internal/app/scope/effects.go`, `internal/infra/controller/scope_effects.go`: the pass and its schedule
- migration `asset_out_of_scope_flag`: columns, copy trigger, dashboard marks
- migration `out_of_scope_hides`: the rule, and the triggers that ask it
- migration `findings_rollup_index_scope`: the findings roll-up index carries the flag, so default counts stay index-only
