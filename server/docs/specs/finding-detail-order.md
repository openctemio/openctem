# Finding page: say it once, line it up

- Status: Agreed
- Design: none

## Problem

On the finding page the overdue band says twice that the finding is late and
never says the date. The task band shows a date without saying which date it
is. In the properties the values start at three different left edges and a
label floats in the middle of a value of several lines. "Show output" takes a
line of its own, so "Proof of fix" falls under the first screen.

It is solved when the bands read alone, the properties read down one line, and
the title of Proof of fix is on a 900 px high screen for a finding with a
short fix text.

## Requirements

- **R1.** The overdue band's text is the due date and why: the days the
  priority class has. The days are named only when they alone give the date
  (not when the known exploited cap or an earlier priority set it).
- **R2.** The task band says what its date is: "Overdue since" or "Due".
- **R3.** From 768 px, a property's label stands on the first line of its value
  and all values start at the same edge, on every page that uses the shared
  property list.
- **R4.** "Show output" is on the title row of Scanner output. The source line
  under the title stays, and the output opens at full width.
- **R5.** The space around the rule between two sections is 16 px on each side.
- **R6.** Nothing the page says today is lost.

## Acceptance scenarios

1. **By class** (R1). Given a P0 finding with 2 days, due December 7 and late,
   then the band says "Due Dec 7, 2026. P0 findings have 2 days, so this one is
   past its deadline."
2. **Capped or earlier** (R1). Given a deadline shortened by the known
   exploited cap, then the band gives the date and no number of days.
3. **No date** (R1). Given a late state without a date, then the band says so
   without a date.
4. **Task** (R2). Given a task past its deadline, then the band says "Overdue
   since" and the date; before it, "Due" and the date; without one, that there
   is no due date.
5. **Output** (R4). Given scanner output, then it is hidden until Show output is
   pressed, by mouse or keyboard, and its source and date show before that.
6. **One edge** (R3). Given the properties at 1440 px, then the text or control
   of every row starts at the same x, and each label is on its value's first
   line.

## Permissions and isolation

- No change: the same response, the same checks. Scanner output stays plain
  escaped text.

## Data

- None.

## Interface

English and Vietnamese together.

## Out of scope

- The order of the page on a phone.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1 | `web/src/features/findings/components/detail/__tests__/finding-sla-late-band.test.tsx` |
| R2 | `web/src/features/remediation-hub/__tests__/finding-task-band.test.tsx` |
| R3 | `web/src/features/shared/components/detail/__tests__/detail-kit.test.tsx`, pictures of each page that uses the list |
| R4, R6 | `web/src/features/findings/components/detail/__tests__/overview-scanner-facts.test.tsx` |
