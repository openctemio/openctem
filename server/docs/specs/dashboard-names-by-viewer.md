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
- **R6.** A limited list says only that it is limited (`names_limited: true`).
  It never says how many rows or names were left out, and it says so to every
  restricted viewer, whether or not anything was left out.
- **R22.** A metric about a named person is refused on organization
  dashboards. A metric may require a permission of every reader.

Numbers follow the dashboard design they belong to; later changes add the
other requirements of that design here.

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

- Folding small groups in breakdowns, the console wording, team dashboards,
  screens and mail.

## Tests

| Requirement | Test |
|---|---|
| R3 | `routes`: `TestOrgData_NamesFollowViewer_DB`, `TestOrgData_TotalsOnlyWithoutFindingsRead_DB` |
| R4 | `routes`: `TestOrgData_SameTotalsForAll_DB` |
| R6 | `routes`: `TestOrgData_NoHiddenRowCount_DB` |
| Cost: campaign progress is not computed to hide names | `routes`: `TestOrgData_HidingNamesComputesNoProgress_DB` |
| Either name check failing shows no name | `widgets`: `TestSeenNames_AFailedCheckShowsNoName` |
| Cost: the two name checks run together | `widgets`: `TestSeenNames_ChecksRunTogether` |
| R22 | `widgets`: `TestCatalog_PersonMetricRefused`, `TestCatalog_MetricNeedsItsPermission`, `TestCatalog_EveryNamingMetricIsLimited` |
