# A failed dashboard read shows an error, never zeros

- Status: Agreed
- Design: none

## Problem

When one of the reads behind the dashboard statistics fails, the server logs
the error and returns zero counts as if they were true. A person reads "0
findings" or "0 overdue" next to a real outage and concludes there is no risk.
It is solved when a figure that could not be read is marked as not read, the
page says "Could not load" with a Retry button in its place, and the figures
that were read keep working.

## Requirements

- **R1.** `GET /api/v1/dashboard/stats` names every part it could not read in a
  list `unavailable`. The list is always present (empty when everything was
  read). The parts are `assets`, `findings`, `repositories`, `recent_activity`
  and `finding_trend`.
- **R2.** One failed read marks only its own parts. The batched figures
  (assets, findings, repositories) fail together because they come from one
  read; the recent activity and the finding trend are separate reads, so each
  fails alone. A failure of one part never changes the figures of another.
- **R3.** The request still answers 200 with the parts that were read. It
  answers an error only when the viewer's data scope cannot be resolved (the
  call is refused, as before).
- **R4.** The log line for a failed read stays; the response carries no error
  text, only the part name.
- **R5.** In the web app, a card or figure that depends on an unavailable part
  shows "Could not load these figures" with a Retry button instead of a number;
  it never shows 0 for a part that was not read. Cards of other parts are not
  affected.
- **R6** (built in the Trends change). The Trends report (`GET /api/v1/dashboard/trends`) does the same: its
  `unavailable` list names `months`, `progress` and `time_to_fix`; a block
  whose read failed shows the same message and Retry while the other blocks
  show their figures. If every read fails the call answers an error, as today.

## Acceptance scenarios

1. **Batched read fails** (R1, R2)
   - Given the batched statistics read fails
   - Then the answer is 200 and `unavailable` holds assets, findings,
     repositories and recent_activity; the finding trend is still read.
2. **Trend read fails alone** (R2)
   - Given only the finding trend read fails
   - Then `unavailable` holds only `finding_trend`; the other figures are the
     real ones.
3. **Scoped activity read fails** (R2)
   - Given a restricted member whose scoped activity read fails
   - Then `unavailable` holds `recent_activity` only.
4. **Everything read** (R1)
   - Then `unavailable` is an empty list, not missing.
5. **No error text** (R4)
   - Then the response contains the part names and no error message.
6. **Card shows the error** (R5)
   - Given `unavailable` holds `findings`
   - Then the findings figure shows "Could not load these figures" with Retry,
     not 0, and an asset figure still shows its number.
7. **Retry** (R5)
   - When Retry is pressed the page asks for the statistics again.
8. **Trends block** (R6)
   - Given the time to fix read fails
   - Then that block shows the message and Retry, and the other two blocks show
     their figures.

## Permissions and isolation

Unchanged: the same routes, the same permission and data scope. The only new
output is the list of part names, which discloses nothing about data.

## Left out

The other dashboard routes already answer an error when their read fails and
the cards already show it; they are not changed here.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3, R4 | `TestDashboardService_GetStats_FailedReadsAreNamed` (tests/unit) |
| R1, R4 | `TestBuildDashboardResponse_UnavailableIsAlwaysAList` (handler) |
| R5 | `use-dashboard-stats.test.tsx`, `stat-unavailable.test.tsx` (web) |
| R6 | Built in the Trends change, not in this one: `TestAssembleTrends_FailedReadsAreNamed` (`tests/unit`) and the failed-read cases of `trends-view.test.tsx` |
