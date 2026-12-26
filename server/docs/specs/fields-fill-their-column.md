# Fields fill their column

- Status: Building
- Design: none (record: `web/docs/ui/page-widths.md`, rules: `web/docs/ui-style-contract.md`, "Page widths")

## Problem

On a settings page the fields sit in the left part of the page while the right part is
empty, and the fields of one form end at different places. The causes are shared, not
on single pages:

- every input, select and combobox had one global maximum width (40rem), whatever box
  it stood in;
- a field grid made as many columns as would fit, also when there were fewer fields
  than columns;
- a section's title stood beside its rows only from a very wide window (1920 px), so
  at 1440 px the title took its own line and the fields the left part of the next;
- a setting's button or switch stopped at a text width instead of at the row's end.

## Requirements

- **R1. The container owns the edges.** In one section, card, dialog or form, every
  full-size field starts and ends where the container starts and ends. No global rule
  gives a field a maximum width.
- **R2. Short on purpose.** A number, a date, a time or a code may be shorter, with an
  explicit size (`w-field-short`, or the field's type).
- **R3. Halves.** Two fields that fit side by side take equal halves. A field alone on its line
  takes the whole line. A field grid never ends in an empty column.
- **R4. Title beside the fields** from a main area of 68rem (a 1366 or 1440 px window
  with the sidebar; the width at which the rows beside the title still draw a setting on
  one line): title and explanation in 18rem at the start, the rows in the rest, the
  title and the first line of the rows on one baseline. Below
  that the title stands above the rows. A section whose rows are a table keeps its
  title above at every width: the table needs the whole width.
- **R5. Very wide windows.** A field alone on its line is at most 60rem long, one of
  a pair at most 70rem (a 2560 px window). A field alone on a row of
  60rem or more puts its label and help in the first half and the control in the
  second. The rows stop growing at 96rem and the title column takes the rest, so the
  page keeps the same two edges as every other page.
- **R6. Controls end the row.** A switch, button or value action of a setting ends at
  the row's end.
- **R7. Text keeps its measure** (40rem). The help under a field is as wide as the
  field, so a one-line hint does not break early beside free room.
- **R8. Nothing else changes:** no field, fact, wording or colour; below 768 px the
  pages look as before; the page's own edges stay the same on every page.

## Acceptance scenarios

1. **A form at 1440 px** (R1, R3, R4)
   - Given General settings in a 1440 px window with the sidebar open
   - When the page is shown
   - Then each section's title stands beside its fields, name and website are equal
     halves, and the address, the time zone and the storage provider end at the same
     edge as the website.
2. **A very wide window** (R5)
   - Given the same page at 1920 and 2560 px
   - Then no field is longer than 960 px and none stops before the section's end.
3. **A dialog** (R1)
   - Given the dialog that creates an SLA policy
   - Then every full-size field spans the dialog's body.
4. **A setting's action** (R6)
   - Given a setting with a button and one with a switch
   - Then both end at the row's end.
5. **A narrow window** (R8)
   - Given a 390 px window
   - Then the page does not scroll sideways and each field takes the full width.

## Permissions and isolation

Layout only: no request, permission, stored value or audit event changes. A reader who
may not change a setting still sees its value as text, in the same place.

## Data

None.

## Interface

`SettingsSection`, `SettingsRow`, `SettingsFieldGrid`, `SettingsField`, `FormField` and
`FormStack` carry the rule; pages set no width of their own on a field.

## Out of scope

- Lists, tables and their toolbars.
- The two-column grid of a record's page (its panel and rail have their own widths).

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3, R6 | `web/e2e/specs/75-field-edges-detector.spec.ts` (the check itself), `web/e2e/specs/75h-field-edges.spec.ts` (the pages) |
| R1, R3, R4, R5 | `web/src/features/shared/components/__tests__/page-widths.test.tsx`, `settings-kit.test.tsx` |
| R5, R8 | `web/e2e/specs/75h-field-edges.spec.ts` at 1440, 1920, 2560 and 390 px |
