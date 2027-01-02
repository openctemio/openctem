# Dashboard metrics: what each number counts

Every number on the dashboards is one formula over one population, and a figure
that has nothing to measure is "not measured" (null, shown as a dash), never 0
or 100. Who may see a figure, and over which assets, is in the
[authorization matrix](authorization-matrix.md#data-scope-layer-2-access-groups); this page is about
what the figures mean.

## Populations

- **Open** is the open lens of the finding status set
  (`vulnerability.OpenStatusSQL`): new, confirmed, in progress, fix applied.
  Resolved, false positive, accepted, duplicate and the pentest drafts (draft,
  in review) are not open.
- Every dashboard figure counts published findings (no pentest draft or
  in-review finding), outside branch-only findings, and follows the viewer's
  data scope and the pentest member-visibility rule.

## Open findings and informational findings

A finding is **informational** when its severity is info or none and its
priority is not P0, P1 or P2. An info or none finding that is exploited
(P0 to P2) is work, not informational. An informational finding is still open:
nothing is closed, deleted or hidden from the record.

The definition is written once (`vulnerability.InformationalSQL` and
`Finding.CountsAsInformational`, which a test compares over every severity and
class). The `informational` filter of the findings list uses it. A test
(`TestOpenFindingQueriesSeparateInformational`) fails when a query over open
findings neither applies it nor records why it does not.

## Counts on assets, groups and business units

`GET /assets` rows, `GET /assets/stats`, asset groups and business units carry
`work_count` and `informational_count` beside `finding_count`
(`findings_total`, `total_findings`). The split uses the definition above.
Held findings are not open and are in no count. Compliance results are in
neither part; where `finding_count` includes them (an asset row), the two parts
add up to less than it. The asset filters `has_findings` and `finding_count`
leave held findings out, as the row does.

## Finding stats (`GET /dashboard/stats`)

| Field | Formula |
|---|---|
| `findings.total` | open findings |
| `findings.by_severity` | open findings by severity (sums to `total`) |
| `findings.by_status` | published findings by status (all statuses) |
| `findings.overdue` | open findings [past their deadline](sla-escalation.md#overdue-follows-the-date), informational ones included |
| `findings.open` | the [open block](#the-open-block); its `overdue` equals the executive summary's `sla_breached` |

### Dashboard widgets

The open, flow and SLA figures of the widgets, and the "fix next" ranking, count
work: informational findings are left out. Two reads keep them: a figure
filtered by a severity, and a figure grouped by severity, which shows them as
their own rows. A widget figure's link to the findings list carries
`informational=false` or `informational=true` to match, so the list total equals
the figure.

## Executive summary (`GET /dashboard/executive-summary`)

| Field | Formula |
|---|---|
| `open` | the [open block](#the-open-block) |
| `findings_total` | `open.work` plus `open.informational`. To be removed: read `open` |
| `p3_open` | open findings of class P3, informational ones included, unclassified ones not. To be removed: read `p3_work` |
| `p3_work` | open work of class P3 or of no class, so `p0_open`, `p1_open`, `p2_open` and `p3_work` add up to `open.work` |
| `new_work`, `resolved_work` | `findings_new_period` and `findings_resolved_period` without informational findings |
| `sla_breached` | open work [past its deadline](sla-escalation.md#overdue-follows-the-date); informational findings past the deadline are `open.informational_overdue` |
| `risk_score_current` | average `risk_score` of the scored assets (above 0) in view; 0 when none is scored but at least one was scanned; null when no asset was scanned yet |
| `risk_score_change` | `risk_score_current` minus the oldest daily snapshot of the period; null when either is missing, and for a viewer with a data scope (snapshots are organization-wide) |
| `regression_rate_pct` | findings reopened in the period per remediated finding; null when none was ever remediated |
| `open_change` | open work now minus open work when the period began: the sum of the daily `net_open_delta` of the dashboard facts, so it equals the net change of `flow.new_vs_fixed` for the same period and scope (a reopened or released finding counts from the day it came back); null while the facts are not built |
| `sla_compliance_pct` | `(tracked - breached) / tracked` over open work that carries an SLA (`sla_status` set and not `not_applicable`); null when `tracked` is 0. "Open within SLA". The daily risk snapshot stores no value on a day with no open deadline, and the trend returns null for it |
| `mttr_{critical,high}_hours` | mean hours from first detection to resolution of the findings remediated in the period; null when none |
| `mttr_{critical,high}_median_hours`, `..._p90_hours`, `..._sample` | median, 90th percentile and count of the same findings; the mean of a right-skewed distribution is not the headline |
| `crown_jewels_at_risk` | crown jewels (assets marked as one; a critical asset alone is not) with at least one open finding of work, of `crown_jewels_designated`; with none marked the pages say "Not measured", never 0 (the attack-path card counts crown jewels on a reachable path; the two are labeled apart) |

### The open block

`open` is the open findings as every surface says them. The executive summary,
its CSV and print exports and the assistant's tools `get_program_figures` and
`finding_stats` give the same figures, counted over the same organization, data
scope and campaign membership. `finding_stats` also leaves out, as its other
counts do, the findings of campaigns kept from AI; `get_program_figures`, like
its other figures, counts them. `list_findings` does not carry the block: its
answer is about its filter.

| Field | Formula |
|---|---|
| `work` | open findings that are not informational and not held |
| `informational` | open informational findings that are not held |
| `held` | open findings held for a check, of any severity |
| `not_seen_lately` | the part of `work` the scanner stopped reporting; it stays in `work` |
| `out_of_scope` | open findings on out-of-scope assets; in no other figure |
| `overdue`, `informational_overdue` | the parts of `work` and of `informational` past their deadline |
| `rule` | 3: informational findings are counted apart |
| `counted_this_way_since` | when an organization that existed before rule 3 was upgraded; absent for a newer one |
| `before.total` | `work` plus `informational`, the single figure as it was counted before; present for 90 days after the upgrade, and only with informational findings |

On the Business impact page a crown jewel is counted as critical whatever its own
rating (`crown_jewels_by_criticality` of the asset statistics says how many are
rated lower). The asset keeps its own rating; inventory filters read that one.

`GET /dashboard/mttr-analytics` follows the same rule: `overall_hours`,
`overall_median_hours` and `overall_p90_hours` are null when nothing was
remediated, and a severity or priority bucket with no remediated finding is
left out.

## Data quality and process (`GET /dashboard/data-quality`, `/dashboard/process-metrics`)

A share of no assets or no findings, a median of no dates and an average of no
decisions are null: `asset_ownership_pct`, `finding_evidence_pct`,
`deduplication_rate` (also null for a viewer with a data scope: the merge log
is organization-wide), `stale_asset_pct`, `median_last_seen_days`,
`median_last_seen_age_hours`, `approval_avg_hours`, `retest_avg_hours`,
`stale_assets_pct`, `avg_time_to_assign_hours`. The counts beside them
(`total_assets`, `approval_count`) stay numbers. A client that needs a number
must not replace null with 0: 0% stale of no assets reads as on target.

The Prioritize stage of the CTEM loop widget is `not_measured` with reason
`no_findings` until the scope has held a finding.

## Velocity (`GET /dashboard/velocity`)

New findings per week by `created_at` and remediated findings per week by
`resolved_at`, from two range scans over the window bucketed by week and joined
to the week series (an equality test pins the result to the previous per-week
join).

## Threat intelligence (`GET /threat-intel/stats`)

Tenant figures count the tenant's open findings in the reader's data scope,
with the pentest visibility rule, in one join of the findings to the catalog
(`CountTenantOpenKEV`); they are never cached:

| Field | Counts |
|---|---|
| `kev.tenant_open_count` | open findings whose CVE is in the KEV catalog |
| `kev.past_due_count` | of those, the KEV due date has passed |
| `kev.tenant_ransomware_open_count` | of those, the KEV entry records known ransomware use |
| `kev.tenant_new_kev_matches_30d` | of those, the CVE entered the catalog in the last 30 days |
| `epss.high_risk_count`, `epss.critical_risk_count` | open findings with EPSS of at least 0.1 / 0.5 |

Catalog figures describe the global feed, are the same for every organization
and are cached briefly: `kev.total_entries`, `kev.ransomware_related_count`,
`kev.recently_added_last_30_days`, `epss.total_scores`. They are context, not
exposure: dashboards show only the tenant figures, and a catalog figure is
labeled as such wherever it appears.
