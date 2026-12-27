# Findings list: why, plain words, less clutter, masking, AI mark

- Status: Agreed (built in five pull requests: U1 to U5, in that order)
- Design: none

## Problem

The findings list shows what is wrong but not why it comes first. The server
already writes the reason for every priority, and the list loads it without
showing it. Before the first row there are about 15 controls, each row menu has
9 items (3 of them only open the finding), urgency is told with acronyms
(KEV, EPSS, SLA), and the same word differs between the list, the detail, the
exports and the tickets. Secret values are masked with no way to see them in
the drawer, and a finding reviewed by AI looks like any other in the list.

It is solved when a person can tell from the row why a finding is urgent, the
first screen has at most 8 controls before the first row, every surface uses
the same words, and an AI review is visible in the list and can be filtered.

## Requirements

### U1: the reason, and the default columns

- **R1.** A "Why" column shows the first part of the priority reason, worded
  from the reason catalog in the page's language. The whole reason is its
  tooltip and is part of its accessible name. A finding with no reason has an
  empty cell.
- **R2.** With no saved choice, the list shows Finding, Priority, Severity,
  Status, Due and Why. Asset, Signals, Source and Created are under Columns.
  Signals can now be hidden.
- **R3.** When the Asset column is hidden, the line under the title names the
  asset first and then the place in it (a file path alone does not say which
  repository). When the Asset column is shown, the line is not repeated.
- **R4.** A person's own saved column choice is kept as saved. A column list
  saved before Signals could be hidden (it names neither `signals` nor
  `hideSignals`) still shows Signals, and does not gain Why. A new save always
  says whether Signals is shown.
- **R5.** On a narrow frame the table drops Signals, then Why, then Due, then
  Severity.
- **R24.** A phone card's first line is priority, severity and time left; its
  last line is the id, the status and the exploit mark. Nothing the card said
  before is lost.
- **R26.** With no sort chosen, findings of the same priority and severity come in
  the order they are due: overdue first, then the nearest date, then those with
  no due date, newest first. The due date of a closed finding does not count.

### U3: less clutter

- **R6.** The page header holds `...` with Export, Add finding, Import results,
  Task from filters and Copy link; the separate Export and Task from filters
  buttons go.
- **R7.** The header Triage button becomes a "Review new N" chip in the chip
  row. The `t` key still starts the review.
- **R8.** Refresh is removed only if the list refetches when the window gets
  focus and after every action on a finding; otherwise it stays.
- **R9.** The row menu has four items: Assign, Create or open ticket, Create or
  open fix task, False positive. The other actions are in the finding's own
  `...`.
- **R10.** The selection is cleared when a filter or the view changes. It is
  kept across pages, unless an action could reach rows the person can no
  longer see; then it is cleared on page change too.
- **R11.** At 1440 px the list has at most 8 controls before the first row.

### U2: the same plain words everywhere

- **R12.** A word changes only through its shared label source, in one pull
  request, for every place that shows it: list, detail, filters, export
  headers, notifications and tickets. A word that cannot change everywhere
  stays as it is.
- **R13.** The words: "Fix applied" becomes "Fixed, waiting for check"; KEV
  becomes "Known exploited" (the Vietnamese wording is agreed in the
  dictionary), with the list and the date in the tooltip; EPSS becomes "Exploit forecast" with the value as a
  percentage; SLA becomes "Due" and an overdue date "N days late"; remediation
  task becomes "Fix task"; Triage becomes "Review new"; Reveal becomes "Show".
  "False positive" and "Resolved" stay.
- **R14.** API values, URL parameters, export column keys and the CLI never
  change.

### U4: masking

- **R15.** One masked-value component with Show is used for evidence values.
  Show has today's gate (the evidence reveal permission and a recent sign-in),
  is audited, and masks the value again after 60 seconds.
- **R16.** Lists show only the masked form, with no Show.
- **R17.** The clear value is never in the page before Show.

### U5: the AI mark

- **R18.** A finding that AI reviewed has the AI mark in its status cell; the
  person's own decision stays visible beside it.
- **R19.** The list can be filtered to findings reviewed by AI.

## Acceptance scenarios

1. **Why** (R1). Given a finding whose reason says it is known exploited and
   reachable, when the list opens, then the Why cell says so in the page's
   language and the tooltip holds the whole reason.
2. **No reason** (R1). Given a finding without a reason, then its Why cell is
   empty and nothing else in the row moves.
3. **First visit** (R2, R3). Given a person with no saved columns, then they
   see Finding, Priority, Severity, Status, Due and Why, and the line under a
   code finding's title reads "repository, path:line".
4. **Old saved view** (R4). Given a view saved with asset, severity and status,
   when it opens, then it shows Asset, Severity, Status and Signals, and no Why.
5. **New save** (R4). Given a person who hides Signals and saves the view, when
   the view opens again, then Signals stays hidden.
6. **Narrow** (R5). Given a frame too narrow for all columns, then Signals goes
   first and Severity last.
7. **Header** (R6, R7, R11). Given an administrator at 1440 px, then at most 8
   controls come before the first row, and Export is in `...`.
8. **No permission** (R6, R9). Given a viewer without export, ticket or fix task
   permission, then `...` and the row menu show none of those items.
9. **Row menu** (R9). Given a finding with a ticket, then the row menu says
   "Open ticket"; without one, "Create ticket".
10. **Selection** (R10). Given three selected rows, when a filter changes, then
    the selection is empty; when only the page changes, it stays.
11. **Words** (R12, R13). Given a finding that is known exploited, then the
    list, the detail, the filter, the export header and the ticket all say
    "Known exploited".
12. **Show** (R15, R17). Given a secret in the evidence, then the page holds
    only the masked form until Show; without the permission there is no Show.
13. **AI mark** (R18, R19). Given a finding AI reviewed and a person then
    confirmed, then the row shows the AI mark and the person's status, and the
    "Reviewed by AI" filter finds it.

## Permissions and isolation

- No permission changes. Every action keeps its API check; a menu hides what
  the person may not do, and the API checks again.
- Data scope: the list read is unchanged. U5 adds one read-only field to the
  list response, filled from the same row the person may already see.
- Another organization: unchanged (the list and the filter return nothing of
  it). U5 adds a cross-organization and an out-of-scope test for the field and
  the filter.
- Masking: Show keeps its permission, recent sign-in and audit. Lists, exports,
  notifications and AI never carry the clear value.
- The AI mark never stands for a decision: the person's status is shown with it.

## Data

- Migration: none for U1 to U4. U5: none if the review state is already
  stored; the list query is measured with EXPLAIN on the large data set.
- Existing data: unchanged. Saved views are read as written (R4).

## Interface

Column "Why"; chip "Review new {count}"; words as in R13, English and
Vietnamese together.

## Out of scope

- Show in the drawer's secret panel: it has no reveal route; a later slice.
- Moving the AI review into the finding's overview.
- The other pages of the vulnerability area.

## Open questions

| Question | Answer |
|---|---|
| Is Asset a default column? | No; the line under the title names the asset (R3). |
| Does Severity stay a default column? | Yes; people and their rules speak in severity. |

## Tests

| Requirement | Test |
|---|---|
| R1 | `web/src/features/findings/lib/__tests__/priority-reason.test.ts` (priorityReasonFirst), `web/src/features/findings/components/cells/__tests__/finding-why-cell.test.tsx` |
| R2, R4 | `web/src/features/findings/lib/__tests__/list-columns.test.ts` |
| R3 | `list-columns.test.ts` (the line under the title) |
| R5 | `list-columns.test.ts` (narrow frame), `web/e2e/specs/30-findings-triage-and-views.spec.ts` |
| R24 | `web/src/features/findings/components/__tests__/finding-phone-card.test.tsx`, `web/e2e/specs/63-findings-phone-cards.spec.ts` |
| R26 | `internal/infra/postgres` `TestFindingListDue_DB`, `TestFindingDueIndexMatchesOpenStatuses_DB`, `TestFindingListUsesDueIndex_DB` |
| R6 to R11 | `finding-row-menu` permission matrix, findings list e2e at 1440 and 390 px |
| R12 to R14 | vocabulary test over the label sources, literal-text ratchet |
| R15 to R17 | masked-value test (nothing clear before Show), permission test |
| R18, R19 | list handler test (field, other organization, out of scope), filter test |
