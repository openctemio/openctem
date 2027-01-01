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
  the period began.
- **R3.** A sentence that states the change says how many findings were found and
  fixed, and, each by its own name and only when there are any, how many were
  reopened, held for a check, no longer held, and closed in another way (accepted,
  a false alarm, gone, or fixed and reopened since).
  A finding that comes back moves the open count on the day it comes back, never
  on the day it was first found.
- **R4.** A day already stored keeps its count. The first day counted with the new
  rule is marked in the API and on the chart.
- **R5.** With no asset marked as a crown jewel, no page shows 0: it says that the
  figure is not measured and why. The number of marked assets is the same on the
  dashboard and the Executive summary.
- **R6.** A figure that cannot be told is absent, never 0 or a guess: before the
  daily facts are built the change is null.
- **R7.** A change over a period that began before reopened and held findings were
  recorded says from which date it is complete. A period that began later, or an
  organization created later, says nothing.
- **R8.** Merging two findings leaves every past day as it was counted and never
  fails because of the recorded periods. An undo gives back what was there.

- **R9.** The headline open count is the work: informational findings are counted
  apart and held ones too, and the executive summary, its exports and the
  assistant's tools give the same [open block](../architecture/dashboard-metrics.md#the-open-block).
  Each of its figures equals the total of the list it stands for. A finding not
  seen lately stays in the count.

## When two findings become one

One finding remains (the survivor), the other is retired as its duplicate. Both
rows stay in the daily facts, each with its own days:

- **The periods stay with the row they belong to.** The survivor and the retired row
  together count as open on a day exactly when one of the two did. Moving the
  retired row's periods to the survivor would say that the survivor was not open
  while it was, and two holds that last would collide. Giving the survivor the time
  in which neither was open would count the retired row's days a second time, or
  redraw days that are already stored (R4).
- **The merge is a change of today.** When both count as open, one leaves the open
  count today, as "closed another way". When only one does, the count stays as it is.
- **First-seen date.** The survivor takes over the earlier date, for its age and its
  deadline. The day it was found itself is kept (`kind` `merged`), so the days
  before it count the retired row alone.
- **A closed survivor.** An open survivor that takes over an acceptance or a false
  alarm leaves the open count today, not on the older date of that decision. One
  that was already closed as fixed keeps its own close date. The acceptance keeps its
  end date, its approver and the approval with its own date. This close is not a fix:
  neither the time to fix nor the deadline figures count it.
- **Holds.** The survivor is held only when neither of the two counted as open. When
  the reason of its hold still stands and the other finding is open only because
  nobody has looked yet, the survivor is shown, not held. A hold means that this
  match may be the target's block page; the other finding was reported without that
  doubt, and it was already counted, in the risk score and announced. Holding the
  survivor would take a finding away that a person already saw, and nobody would
  notice. Shown wrongly, it costs one look. The survivor's timeline says that it is
  no longer held and why, or that it took a hold over; any other end of a hold has
  no entry there. A held survivor that takes over an acceptance or a false alarm is
  closed, and its hold ends with it.
- **Undo of a location merge.** Both get back the periods they had. What happened to
  the survivor in between stays, unless it goes back to closed.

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
   - Then every page counts it, from the day it was released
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
8. **Old findings are reopened** (R2, R3)
   - Given 5 findings closed last month, and nothing new or fixed this week
   - When they are reopened
   - Then each page says 5 more open, and the sentence says 5 reopened
9. **An open finding is held** (R2)
   - Then the open count and its change both fall by one, on the day of the hold
10. **Closed and reopened twice in one period** (R2)
    - Then the change is 0 and each day has its own part
11. **The period began before the upgrade** (R7)
    - Given an organization that existed at the upgrade
    - When a person opens the last 30 days, 10 days after it
    - Then the change says from which date it is complete
    - And 40 days after it, nothing is said
12. **Two findings are merged** (R8)
    - Given one was open while the other was closed, or both are held, or the
      retired one was found and closed before the survivor was found
    - When they become one
    - Then every past day has the open count it had, and only today can change
13. **A held finding is merged with an open one** (R8)
    - Given a finding held for a reason that still stands, and one nobody looked at
    - When they become one
    - Then it counts as open, and its timeline says that the merge ended the hold
14. **An accepted finding is merged into an open one** (R8)
    - Then the open count falls today, the acceptance keeps its end date and its
      approver, and no figure counts a fix
15. **A location merge is undone** (R8)
    - Then the periods and the days of both are what they were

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

- Migration: `finding_open_gaps` adds a small table, one row per period in which a
  finding was closed or held and then came back, and the trigger that writes it in
  the same statement, whoever changes the finding: a person, a bulk change, an
  import, a merge, a hold or another trigger. The organization is part of its key,
  and its rows are deleted with the finding or the organization. `facts_count_what_came_back` replaces the function that
  builds the daily facts and adds the counts `held` and `released` to a day.
  `facts_leave_held_out` replaces two functions and queues the assets
  with an open held finding for the background recount. `risk_snapshot_open_rule`
  adds one nullable column.
- Existing data: no backfill. Each organization that exists at the upgrade gets the
  time of the upgrade in `dash_fact_status.change_known_since`; it is empty for one
  created later. Findings and stored days are unchanged. The down migrations
  restore the functions and drop the column.
- Size: measured with 20,000 findings on 500 assets and a year of days; the change
  figure is one indexed read of the daily facts.

## Interface

- `GET /dashboard/executive-summary`: adds `open_change` (null when it cannot be
  told) and `crown_jewels_designated`.
- `GET /dashboard/executive-summary?only=open`: `open` and `never_found` only,
  counted by the same code for the same reader. The dashboard's card reads it.
  The answer is kept 60 s, keyed by everything the count was read with, so two
  readers share it only when their scope is the same.
- `open_change_known_since` there, and `change_known_since` on a dashboard widget:
  the time from which the change is complete, only when the period began before it.
- The CSV of the Executive summary has both as rows; empty when it cannot be told.
- `GET /dashboard/risk-trend`: a point adds `open_rule_changed`,
  `findings_open_work` (null when unknown), `recounted` and `recounted_on`.
  `open_rule` 3 stores the work apart and is not marked: `findings_open` counts
  as under rule 2.
- `flow.new_vs_fixed`: `totals` and `previous_totals` add `net`, `reopened`,
  `held` and `released`. `brief.weekly`: the change adds the chips `reopened`,
  `held`, `released` and `closed_otherwise`.
- Dashboard: "3 fewer open: 6 found, 2 fixed, 7 closed another way".
- Dashboard, Executive summary and Program health: the "Open findings" card, one
  component ([console](../architecture/findings-work-views.md#console)).
- Reports: the "Open findings" tile is the same work figure, with "Plus N
  informational" under it.
- Program health, under the chart: "Counted differently from (date): findings held
  for a check, benchmark checks and private program assets no longer count as open.
  Earlier days keep their count."

## Out of scope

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
| Periods from before the migration? | Not known, not guessed: such a finding is drawn as open since it was found, as before, and the page says from which date the change is complete. |
| Read the finding's timeline instead of a table? | No. A hold has no entry there, and the entry of a person's move is written after the move is committed. |

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R4, R5, R6 | `internal/infra/controller` `TestFiguresAgree_DB` |
| R3 | `internal/app/dashboard/widgets` `TestNetChange_IsNotFoundMinusFixed`, `TestNetChange_TellsReopenedAndHeldApart`, web `viz.test.tsx` |
| R2, R4, R6 | web `program-health-view.test.tsx`, `trend-points.test.ts` |
| R7 | `TestChangeKnownSince`, `TestFiguresAgree_DB`, web `widget-view-items.test.tsx`, `program-health-view.test.tsx` |
| R8 | `internal/infra/postgres` `TestMergedFindingsKeepTheirDays_DB`, `TestMergeTakesOverAnAcceptance_DB`, web `finding-activity-vi.test.ts`, `tests/integration` `TestLocationMerge_SkipsAndReopen` (`-down gives back the periods`), `TestFindingMergeCoversEveryFindingReference` |
| R9 | `TestOpenFigures_EqualTheListsTheyLinkTo`, `TestExecutiveSummary_InformationalIsNotWork` |
| R9 | web `open-findings-card.test.tsx`, `count-label.test.ts`, `page-request-informational.test.ts`, `trend-points.test.ts` |
| R5 | web `insights/executive/__tests__/page.test.tsx` |
