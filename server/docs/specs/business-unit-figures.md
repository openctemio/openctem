# Business unit figures from the dashboard facts

- Status: Agreed
- Design: [criticality-propagation.md](../architecture/criticality-propagation.md)

## Problem

A unit whose assets come through an asset group shows 0 assets and 0 findings.
Counting them live would make the unit list slow or fail in an organization
with millions of findings, and every page that only needs the units' names
would fail with it. It is solved when a unit counts all its assets, reads the
findings the dashboards already count, and the names never wait for figures.

## Requirements

- **R1.** A unit's assets are those added to it and those of the asset groups
  linked to it, each once, in its figures, "never scanned", the asset list
  filter and the asset facet.
- **R2.** The open and critical findings of a unit are the sum of the dashboard
  facts of its assets. A finding counts once per unit.
- **R3.** Figures cover only assets in the reader's data scope and only findings
  the reader may see.
- **R4.** While the facts of an organization are not built, the findings are
  counted live by the same rules if it has at most 50,000 findings (findings
  linked as one issue count one by one until then). With more, the counts are
  absent and the page says "Not counted yet". A 0 is always a
  counted 0.
- **R5.** When the finding counts fail or take longer than 3 seconds, the units
  arrive with their names, owners and asset figures, without finding counts.
- **R6.** A list that needs only names asks for no figures (`figures=none`) and
  never reads assets or findings for them.

## Acceptance scenarios

1. **Through a group** (R1): a unit with 2 assets in a linked group shows 2; the
   same asset added directly and in a second group still counts once.
2. **Same number as the dashboards** (R2): given built facts, the unit shows the
   open findings of its assets as the facts have them.
3. **Limited reader** (R3): sees the figures of their own assets only; a pentest
   finding counts only for the members of its campaign.
4. **Facts not built** (R4): a small organization reads live numbers; a large one
   reads no count, and the page says "Not counted yet".
5. **Counts fail** (R5): the list answers 200 with names and asset figures.
6. **Picker** (R6): the unit filter of the asset list works while counts fail.

## Permissions and isolation

- Who may do it: unchanged (`assets:read`).
- Data scope: every figure is computed under the reader's scope; no stored total
  is shown.
- Another organization: every joined table is limited to the reader's
  organization; its units answer 404 as before.
- What could be abused: reading totals of assets or findings the reader may not
  open. Absent counts say nothing about how many there are.
- Audit: none, it is a read.

## Data

- Migration: none.
- Existing data: unchanged. The counters stored on `business_units` are not read.
- Size: a unit with 6,400 assets and 1.92 million findings.

## Interface

`GET /business-units` and `GET /business-units/{id}`: `finding_count` and
`critical_finding_count` are null when they are not counted. New query parameter
`figures=none` on the list: all figures are null.

## Out of scope

- Scan windows and CI gate policies of a unit match directly added assets only.
- The rule of a smart asset group that names a unit matches directly added
  assets only: through its own link a group would keep its assets for ever.

## Tests

| Requirement | Test |
|---|---|
| R1 | `TestBusinessUnitFigures_ThroughGroups_DB`, `TestBusinessUnitFiguresCountGroupMembers` |
| R2, R3, R4 | `TestBusinessUnitFindingCounts_DB` |
| R5, R6 | `TestBusinessUnitList_FiguresNeverBlockTheNames`, `use-business-units.test.tsx` |
| R4 on the page | `business-impact-counts.test.tsx`, `risk-score-badge.test.tsx` |
