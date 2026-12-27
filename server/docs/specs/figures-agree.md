# Figures that agree

- Status: Building
- Design: none. Definitions: [dashboard metrics](../architecture/dashboard-metrics.md)

## Problem

The dashboard, Program health and the Executive summary answered the same
questions with different numbers. A person who opened two of them could not tell
which one was right. Four causes:

1. The dashboard counted held findings as open; the Executive summary did not.
2. The dashboard's net change was found minus fixed. Accepted findings and false
   alarms leave the open count too, so the text could say "more open" while the
   count fell.
3. Program health subtracted a stored day from today's count. The stored days
   also counted held findings, benchmark checks and private program assets.
4. With no crown jewel marked, the Executive summary showed 0, which reads as an
   all-clear; the dashboard said that nothing was marked.

It is solved when one fixed set of findings gives one number on the three pages.

## Requirements

- **R1.** The open count is the same on the dashboard, the Executive summary,
  Program health and the day stored today: held findings, compliance findings and
  findings on private program assets are not in it.
- **R2.** The change of the open count over a period is the same on the dashboard
  and on Program health, and equals the open count now minus the open count when
  the period began, except for the findings named under Out of scope.
- **R3.** A sentence that states the change says how many findings were found,
  fixed and closed another way when found minus fixed is not the change.
- **R4.** A day already stored keeps its count. The first day counted with the new
  rule is marked in the API and on the chart.
- **R5.** With no asset marked as a crown jewel, no page shows 0: it says that the
  figure is not measured and why. The number of marked assets is the same on the
  dashboard and the Executive summary.
- **R6.** A figure that cannot be told is absent, never 0 or a guess: before the
  daily facts are built the change is null.

## Acceptance scenarios

1. **One data set, one number** (R1, R2)
   - Given findings that are open, new, fixed, accepted, false alarms, held, a
     benchmark check and on a private program asset
   - When a person opens the three pages for the same period
   - Then the open count and its change are the same on each
2. **More found than fixed, fewer open** (R3)
   - Given 6 found, 2 fixed and 7 accepted this week
   - When the dashboard shows the week
   - Then it says 3 fewer open, with the three counts
3. **A held finding is released** (R1)
   - Given a held finding that no page counts
   - When a check confirms it
   - Then every page counts it, from the day it was first found
4. **Days from before the change** (R4)
   - Given a day stored with 7 open by the old rule
   - When today is stored with 4
   - Then the old day still says 7 and today is marked
5. **No crown jewel marked** (R5)
   - Given an asset with critical criticality that nobody marked
   - When the Executive summary is opened
   - Then it says that no asset is marked as a crown jewel
6. **Member with a limited scope** (R1, R2)
   - Given a member who sees one asset
   - Then the figures count that asset only and still agree
7. **Another organization** (R1)
   - Then its figures count its own findings only

## Permissions and isolation

- Who may do it: unchanged (`dashboard:read`).
- Data scope: the new change figure reads the dashboard facts through the same
  tenant, data scope and campaign rules as the widgets.
- Another organization: never counted; the tenant comes from the signed-in person.
- What could be abused, and what stops it: a figure that counted hidden rows would
  tell a member that they exist. The stored trend is organization-wide and stays
  hidden from a member with a limited scope.
- Audit: none, reads only.

## Data

- Migration: `facts_leave_held_out` replaces two functions and queues the assets
  with an open held finding for the background recount. `risk_snapshot_open_rule`
  adds one nullable column.
- Existing data: findings and stored days are unchanged. The down migrations
  restore the functions and drop the column.
- Size: measured with 20,000 findings on 500 assets and a year of days; the change
  figure is one indexed read of the daily facts.

## Interface

- `GET /dashboard/executive-summary`: adds `open_change` (null when it cannot be
  told) and `crown_jewels_designated`.
- `GET /dashboard/risk-trend`: a point adds `open_rule_changed`.
- `flow.new_vs_fixed`: `totals` and `previous_totals` add `net`. `brief.weekly`:
  the change adds the chip `closed_otherwise`.
- Dashboard: "3 fewer open: 6 found, 2 fixed, 7 closed another way".
- Program health, under the chart: "Counted differently from (date): findings held
  for a check, benchmark checks and private program assets no longer count as open.
  Earlier days keep their count."

## Out of scope

- A finding that is reopened, held or released during the period moves the change
  on the day it was first found, not on the day it happened: the daily facts do
  not know the earlier closing or hold. Solved next, in a change of its own.
- Findings linked as the same issue count once per asset on the dashboard and one
  by one on the Executive summary and the findings list.
- "Crown jewels exposed" on the dashboard counts open P0 and P1 findings, "Crown
  jewels with open findings" on the Executive summary counts every priority: two
  questions with two names.
- The risk score, its history and the cycle reports.

## Open questions

| Question | Answer |
|---|---|
| Recount the stored days? | No. They are history; the change is marked. |

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R4, R5, R6 | `internal/infra/controller` `TestFiguresAgree_DB` |
| R3 | `internal/app/dashboard/widgets` `TestNetChange_IsNotFoundMinusFixed`, web `viz.test.tsx` |
| R2, R4, R6 | web `program-health-view.test.tsx`, `trend-points.test.ts` |
| R5 | web `insights/executive/__tests__/page.test.tsx` |
