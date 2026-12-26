# Pages hold still when switching

- Status: Building
- Design: none

## Problem

A person who switches between the tabs of a section sees the tabs, the search row
and the main button jump, because each page puts a different amount of text or
figures above them. Up to 380px moved between two tabs. The eye loses its place and
a second click lands on the wrong control. It is solved when nothing that two
sibling pages share moves.

## Requirements

- **R1.** Between any two pages of one section (its tabs, and the views of one view
  switch) the title, the main button's end edge, every tab, the view switch and the
  search row must keep their place, 0px in both directions, from the first frame of
  the next page.
- **R2.** The same holds while answers load, when they are empty, when they fail, and
  when a notice arrives late.
- **R3.** Every page of a section must open with one lead row of the same height, at
  the same place: the list's name with its count and one short fact, or one sentence.
- **R4.** The lead must never say more than the page knows: no number while it loads or
  after a failed read, and every number counted in the reader's data scope.
- **R5.** No text may disappear: what no longer has a row of its own is behind the
  lead's info button.
- **R6.** Headline figures and notices of a list must stand under its search row.
- **R7.** The pages must not send more requests than their budget allows today.

## Acceptance scenarios

1. **Switching** (R1, R3, R6)
   - Given a page of Assets, Attack surface, Scans, Remediation, Scope or Teams, at
     1440, 1024 or 390px, in English or Vietnamese
   - When the person opens the next tab
   - Then nothing the two pages share moves
2. **Slow, empty and failed answers** (R2, R4)
   - Given the next page's answers are held back, empty or fail
   - When the person opens it, and then the answers arrive
   - Then nothing the two pages share moves, and a failed read shows no number
3. **A late notice** (R2)
   - Given the notice about outdated vulnerability data comes after the page is drawn
   - Then nothing moves
4. **View only** (R3, R5)
   - Given a person who may read but not change the teams
   - When they open the page
   - Then the lead says "View only", and what it replaced is behind the info button
5. **A person with a limited data scope** (R4)
   - Given a member who sees the assets of one team
   - Then the numbers in the lead equal the totals of the lists that member opens

## Permissions and isolation

- Who may do it: unchanged, the pages' own permissions
- Data scope: every number comes from a read the page already made for this person
- Another organization: unchanged
- What could be abused, and what stops it: a number that counts more than the reader
  may see would tell them about hidden assets; no new read or endpoint is added
- Audit: none

## Data

- Migration: none
- Existing data: unchanged
- Size: no new queries

## Interface

`PageLead` in `web/src/features/shared/components/page-lead.tsx`; rules in
`web/docs/ui-style-contract.md`, "Pages hold still".

## Out of scope

- The remaining sections, which follow with the same parts
- Text sizes
- The title and the tabs in one shared layout that never redraws

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3 | `web/e2e/specs/sibling-holds-still.spec.ts` |
| R3, R4, R5 | `web/src/features/shared/components/__tests__/page-lead.test.tsx` |
| R4 | `web/e2e/specs/sibling-lead-scope.spec.ts` |
| R7 | `web/e2e/specs/request-budget.spec.ts` |
