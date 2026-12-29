# Daily snapshot of the open findings

- Status: Building
- Design: [dashboards.md, "Daily snapshot"](../architecture/dashboards.md#daily-snapshot)

## Problem

A dashboard cannot say truthfully how many findings a business service had open, or overdue, a
month ago. The daily facts derive the past from what a finding looks like today: change its
priority, or move its asset to another service, and last month changes with it. Deadlines, owners
and memberships have no history at all. The figures have to be stored on the day itself. It is
solved when a stored day reads the same a year later.

## Requirements

- **R1.** Once the dashboard facts of an organization are built, each UTC day has one row per
  subject and priority class: open, overdue, without a deadline, reachable from the internet, known
  exploited, days since the first detection of the oldest open finding, assets, and assets with an
  owner.
- **R2.** The subjects are the whole organization, each business service, each business unit, and
  "in no service" and "in no unit" (findings without an asset included). A finding counts once in a
  subject, however often its asset is linked to it. A unit has its own members, directly or through
  a group, not those of the units below it. A subject with nothing open has rows of zeros.
- **R3.** Open, overdue, without a deadline, reachable, known exploited and assets are counted by the
  same code as the live widgets.
- **R4.** An asset has an owner when a user or a group is its **primary or secondary** owner. The
  live data quality scorecard counts an owner in any role, informed and stakeholder contacts
  included, so its share can be higher. The scorecard is unchanged; a stored day cannot be corrected
  later, so the snapshot has the stricter rule from its first day.
- **R5.** The day is stored soon after it starts, and again in its last hour as the day's close.
  Storing a day again replaces its rows and touches no other day.
- **R6.** A past day is never computed, corrected or filled in. The history starts on the day of the
  upgrade; a day on which the platform did not run is missing, not zero.
- **R7.** Days are kept as long as the daily facts (from the first day of the month 13 months ago)
  and go with the organization when it is deleted.
- **R8.** One organization that fails or is slow stops no other. It stays due and is tried again.

## Acceptance scenarios

1. **Equal to the live figures** (R1, R3, R4)
   - Given findings of every state, on live, deleted, private program and out-of-scope assets
   - When the day is stored
   - Then each figure of the organization equals the live metric, and an asset with only an informed
     or stakeholder contact has no owner
2. **Shared assets** (R2)
   - Given an asset linked twice to one service, linked to a second one, and in a unit directly and
     through a group
   - When the day is stored
   - Then each of these subjects counts its findings once
3. **In none** (R2)
   - Given an asset in no service and a finding without an asset
   - When the day is stored
   - Then both are in the "in no service" rows
4. **Again on the same day** (R5)
   - Given a stored day, then a finding fixed and a service deleted
   - When the day is stored again
   - Then it has the new figures without that service, and yesterday is unchanged
5. **Missed day** (R6)
   - Given a day on which nothing was stored
   - When the next day is stored
   - Then the missed day has no rows
6. **Facts not built** (R1)
   - Given an organization whose facts are still being built
   - When the job runs
   - Then nothing is stored for it, instead of zeros
7. **Two organizations** (R2, R8)
   - Given two organizations, and a link of the first that names a service of the second
   - When both days are stored
   - Then neither has a row or a figure of the other
8. **Retention and deletion** (R7)
   - Given days before the kept history
   - When the organization's next day is stored
   - Then its older days are gone and another organization's are not; deleting the organization
     removes all its days

## Permissions and isolation

- Who may do it: nobody calls it; a background job writes the table. This change adds no route, page
  or setting.
- Data scope: the rows cover the whole organization, so a later reader must never show them to a
  viewer with a limited scope, nor on a dashboard published for a part of the organization.
- Another organization: every read and write filters on the tenant, memberships and subjects
  included.
- What could be abused, and what stops it: counts of a service a viewer may not see (no reader
  exists; the rule above binds the first one). A slow organization holding the database (a statement
  limit of 2 minutes, one organization at a time, one replica).
- Audit: none; derived figures, no act of a person.

## Data

- Migration: `dashboard_open_day` adds the table `dash_open_day` and its indexes.
- Existing data: unchanged. Rolling back drops the stored days, which cannot be computed again.
- Size: five rows per subject and day, whatever the number of findings: 80 rows a day, about 32,000
  in 13 months, for 8 services and 5 units.

## Out of scope

- Showing the history on a dashboard, and an API for it.
- Figures for days before the upgrade.
- Changing the owner rule of the data quality scorecard.

## Open questions

| Question | Answer |
|---|---|
| Two linked findings of one issue count once. Which date is the oldest? | The earliest open finding of that asset and priority class, also when it is the linked one. |

## Tests

In `internal/infra/postgres` unless named otherwise.

| Requirement | Test |
|---|---|
| R1 | `TestDaySnapshot_EqualsLiveMetrics_DB`, `TestDaySnapshot_Due_DB` |
| R2 | `TestDaySnapshot_Subjects_DB` |
| R3 | `TestDaySnapshot_EqualsLiveMetrics_DB`, `TestDaySnapshot_LinkedFindings_DB` |
| R4 | `TestDaySnapshot_EqualsLiveMetrics_DB` |
| R5 | `TestDaySnapshot_Subjects_DB`, `TestDaySnapshot_Due_DB`, `TestDaySnapshot_UTCDay_DB`; `pkg/domain/dashboardfact`: `TestSnapshotDueSince` |
| R6 | `TestDaySnapshot_Subjects_DB` |
| R7 | `TestDaySnapshot_Subjects_DB` |
| R8 | `internal/infra/controller`: `TestDashboardDaySnapshot_OneFailureDoesNotStopTheOthers`, `TestDashboardDaySnapshot_SlowOnesDoNotStarveTheRest` |
