# Asset group finding counts from the dashboard facts

- Status: Agreed
- Design: [asset-group-recalculation.md](../architecture/asset-group-recalculation.md)

## Problem

The asset group list counts the open findings of every group live. With 50,000
assets in groups the read takes seconds, and the number differs from the
dashboards, which count compliance results and linked findings differently. It
is solved when the list reads the counts the dashboards already keep.

## Requirements

- **R1.** The open findings of a group are the sum of the dashboard facts of its
  members, in the list, its totals, the "has findings" filter and the page of
  one group.
- **R2.** A held finding is not counted, and counts again when it is released.
  Leaving it out never hides another finding.
- **R3.** The count covers only members in the reader's data scope and only
  findings the reader may see, by the same rules as the findings list.
- **R4.** A member that is removed and an asset that is deleted stop counting
  at once.
- **R5.** When a finding change waits for more than 2 minutes, the page says when
  the findings were counted. Otherwise it says nothing.
- **R6.** While the facts of an organization are not built, the findings are
  counted live, by the same rules.

## Acceptance scenarios

1. **Same number as the dashboards** (R1): given built facts, the group shows the
   dashboards' open findings of its members.
2. **Held finding** (R2): the number falls when it is held and rises when it is
   released; a real finding linked with a held one is counted.
3. **Limited scope** (R3): a member with one of two assets reads the findings of
   that asset only.
4. **Reader outside a campaign** (R3): the count holds what their findings list
   holds.
5. **Member removed, asset deleted** (R4): the number drops without a recount.
6. **Waiting change** (R5): 10 minutes old, the page says so; a moment old, it
   does not.
7. **Facts not built** (R6): scenarios 2 to 4 give the same numbers.

## Permissions and isolation

- Who may do it: unchanged (`asset-groups` read permission).
- Data scope: counts cover only members in scope; no stored total is shown.
- Another organization: every joined table is limited to the reader's
  organization; its groups answer 404 as before.
- What could be abused: reading totals of assets or findings the reader may not
  open. The counts are computed under the reader's own rules.
- Audit: none, it is a read.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: 20 groups with 50,000 assets.

## Interface

`GET /asset-groups/stats` has a new optional field, `findings_as_of`. The header
of the Findings column says "Counted 10 minutes ago" (hover text, read out by a
screen reader). It takes no line of its own: it arrives after the list.

## Out of scope

- The number of members never scanned, which the page reads in a request of its own.

## Tests

| Requirement | Test |
|---|---|
| R1, R4 | `TestAssetGroupFindings_ReadFromFacts_DB`, `TestAssetGroupFindings_PlanReadsFacts_DB` |
| R2 | `TestAssetGroupFindings_HoldAndRelease_DB`, `TestAssetGroupFindings_SameRulesFromFactsAndLive_DB` |
| R3, R6 | `TestAssetGroupFindings_SameRulesFromFactsAndLive_DB` |
| R5 | `TestAssetGroupStats_SaysHowOldTheFindingsAre_DB`, `groups-list-states.test.tsx` |
