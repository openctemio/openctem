# Dashboard names follow the viewer

- Status: Building
- Design: [dashboards](../architecture/dashboards.md#scope-and-isolation)

## Problem

An organization dashboard shows the same totals to everyone who may open it.
Its lists also name things: findings, assets, campaigns, attack paths and fix
titles. Those names must be limited to what the reader can open themselves, so
a shared dashboard never names an item the reader's own lists would not.

## Requirements

A *restricted viewer* is one with a limited data scope, or without the entity
permission of the metric (`findings:read`, `remediation:read`,
`attack_surface:paths:read`).

- **R3.** On the data, refresh and home reads of an organization dashboard,
  every name is one the reader can open now. Without the metric's permission
  there are no names, only totals.
- **R4.** Totals are the same for every reader.
- **R5.** A restricted viewer is shown no named group of 1 to 4. See
  [small groups](#small-groups-r5).
- **R6.** A limited list says only that it is limited (`names_limited: true`).
  It never says how many rows or names were left out, and it says so to every
  restricted viewer, whether or not anything was left out.
- **R22.** A metric about a named person is refused on organization
  dashboards. A metric may require a permission of every reader.

Numbers follow the dashboard design they belong to; later changes add the
other requirements of that design here.

## Small groups (R5)

Applied to organization dashboards and to the organization figures of
`/dashboard/stats`, for a restricted viewer, after the names are filtered.
Stored figures are not changed.

A group is folded only when its dimension names something: a team, owner or
person, asset, campaign, tag, source, business unit and the like. A fixed scale
(severity, priority class, SLA state, age band, status, KEV, reachability,
certificate expiry) is never folded: the step is fixed, it names no one, and
"2 critical" is an alarm that must stay visible. Every dimension says in the
registry whether it names a group (`dimensionNamesGroup` in
`pkg/domain/dashboard`); a test refuses a dimension without that entry.

| Kind of figure | Rule |
|---|---|
| Count by a named group | A group of 1 to 4 is counted in `other`; while `other` is 1 to 4, the next smallest group joins it. A zero stays a zero. A total of 1 to 4 has no split, only the total (`unsplit: true`) |
| Count by a fixed scale | Kept as it is |
| Count matrix | Applied per axis. Along a named axis, small groups (by their total) go together into one `other` row or column, as above; the other axis stays. A line of the named axis that still has a cell of 1 to 4 keeps its total and loses its split (its cells are `null`; `row_totals`, or `col_totals` when only the columns are named). A total of 1 to 4 has no split (`unsplit`, `total`). With two fixed scales nothing is folded |
| Weekly count split by team | As a count by group, on the number of items behind each row |
| Rate, duration or median row | Left out when built on fewer than 5 items (a campaign's progress row: fewer than 5 fix tasks, also for a campaign the reader may open). `rows_left_out: true`, shown as "rows with too few items are not shown", with no number |
| Fixed bands, parts of a figure, overlapping causes, asset types on a new dashboard | Kept: the band is fixed and names no person, team or asset. Split by a named group, the group rule applies |

On `/dashboard/stats` the counts by severity, finding status and asset status
are fixed scales and are kept; asset types and sub-types under 5 stay folded,
as that route did before.

The rows a widget's limit cuts are counted in `other`, for every reader, so
the rows always add up to the total and every reader gets the same shape.

Limit: the total is the same for every reader, so a restricted viewer can
still subtract what they can see from it. Folding stops one breakdown from
singling out a small group; it does not stop someone from comparing several
widgets that split the same items in different ways.

## Acceptance scenarios

1. **Member with a limited scope** (R3, R4) Given findings on two assets and a
   member who sees one, when they read an organization dashboard, then the
   lists name only that asset and its findings, the fix list carries no
   titles, only their campaigns are listed, and the totals equal an
   administrator's.
2. **Full data, no `findings:read`** (R3) Given such a reader, then no name,
   title or asset id of a finding appears, and no out-of-scope count.
3. **Organization manager without entity permissions** (R3) Given a holder of
   `dashboards:org:manage` only, then no name appears.
4. **No hidden row count** (R6) Given two equal viewers, one organization with
   pentest findings they cannot see and one without, then the response tells
   them apart in neither a count nor the mark.
5. **Administrator** (R3) Given an unrestricted reader with the permissions,
   then nothing changes.

## Permissions and isolation

- Who may do it: unchanged (`dashboards:org:view` or `dashboards:org:manage`).
- Data scope: resolved strictly for the reader; an error fails the read. Rows
  without an asset are left out for a restricted viewer.
- Another organization: 404, unchanged. Every query filters on the tenant.
- What could be abused, and what stops it: reading names through a shared
  figure. Names are filtered per request on a copy; the stored snapshot holds
  the organization's figures and is never changed by a reader.
- Audit: none (reads).

## Data

- Migration: none.
- Existing data: unchanged.
- Size: at most one visibility query per read for a restricted viewer, over the
  few hundred asset ids the lists can hold, plus one campaign list read. The
  two run together, so a read holds at most two connections. If either fails,
  the read fails and no name is returned. The visibility query looks the ids
  up by index, so its cost does not grow with the number of assets.

## Interface

`names_limited` on a widget of an organization dashboard.

## Out of scope

- Series split over time, the severity figures of the exposure flow, the
  console wording, team dashboards, screens and mail.

## Tests

| Requirement | Test |
|---|---|
| R3 | `routes`: `TestOrgData_NamesFollowViewer_DB`, `TestOrgData_TotalsOnlyWithoutFindingsRead_DB` |
| R4 | `routes`: `TestOrgData_SameTotalsForAll_DB` |
| R5, count by group | `pkg/domain/dashboard`: `TestFoldSmallGroups`, `TestFoldCounts_NeverIsolatesASmallGroup` (property); `widgets`: `TestFoldWidget`; `routes`: `TestOrgData_SmallGroupsFold_DB` |
| R5, matrix | `pkg/domain/dashboard`: `TestFoldMatrix`, `TestFoldMatrix_NeverShowsASmallGroup` (property); `widgets`: `TestFoldWidget`; `web`: `small-groups.test.tsx` |
| R5, which dimensions are named | `pkg/domain/dashboard`: `TestEveryDimensionSaysWhetherItNamesAGroup`, `TestDimensionNamesGroup` |
| R5, fixed scales are kept | `widgets`: `TestFoldWidget`; `routes`: `TestOrgData_SmallGroupsFold_DB`, `TestDashboardStats_FollowTheViewer_DB` |
| R5, teams, rates, fixed bands | `widgets`: `TestFoldWidget`, `TestTicketsPerTeamWeek_TeamsPastTheLimitAreOther`; `web`: `small-groups.test.tsx` |
| R6 | `routes`: `TestOrgData_NoHiddenRowCount_DB` |
| Cost: campaign progress is not computed to hide names | `routes`: `TestOrgData_HidingNamesComputesNoProgress_DB` |
| Either name check failing shows no name | `widgets`: `TestSeenNames_AFailedCheckShowsNoName` |
| Cost: the two name checks run together | `widgets`: `TestSeenNames_ChecksRunTogether` |
| R22 | `widgets`: `TestCatalog_PersonMetricRefused`, `TestCatalog_MetricNeedsItsPermission`, `TestCatalog_EveryNamingMetricIsLimited` |
