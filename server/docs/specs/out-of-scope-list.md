# The out-of-scope list

- Status: Building
- Design: [RFC-054](../rfcs/RFC-054-scope-model.md) (§15); [Out of scope](out-of-scope.md); [Waiting for approval](out-of-scope-waiting.md)

## Problem

Nobody finds the list of what is out of scope: it sits behind a figure on the Scope page that does not look like a
switch. The list mixes rules in effect with lifted and ended ones. It does not say how many machines a rule takes out,
cannot be sorted or filtered by end date, and offers no way to act on several rules. With 5,000 rules a person who
looks for what ends this week reads 250 pages. The count a dialog shows before saving takes 53 seconds for 25 names in
an inventory of 200,000 assets.

"Rule" below is one scope exclusion.

## Requirements

**Find it**

- **R1.** The Scope pages have one row of tabs: In scope, Out of scope, Not decided, Waiting, Programs, Letters. The
  first four carry their count. Waiting is always there, with 0 when nothing waits. A count that could not be read
  shows as unknown, never as 0.
- **R2.** Each has its own address: `/scope`, `/scope/out`, `/scope/undecided`, `/scope/waiting`. Every old address
  (`?view=`, `?tab=`, `?search=`) leads to the same place as before.
- **R3.** The command palette finds the list by "out of scope", "exclude", "exclusion", "not ours", "do not scan" and
  the Vietnamese words for them.

**Read it**

- **R4.** The list shows rules in effect first and by default; lifted, ended and refused ones are one filter away.
- **R5.** A row says what is out and what it covers, why with the reason, how many assets it takes out, who added it and
  when, and until when. A rule for a path takes out no asset, and its row says which part of the site it names instead
  of "0 assets".
- **R6.** The asset count equals what the inventory calls out of scope because of that rule, inside the reader's data
  scope. It links to those assets. It loads after the rows and never delays them.
- **R7.** The list filters by why, by state and by "ends within N days", and sorts by date added, end date and name. The
  filters and the sort are part of the address.
- **R8.** Above the list are at most two lines that ask for something: how many rules end within 30 days, and how many
  are already covered by a wider rule, each with a count and one button. A line with nothing to say is not shown.

**Act on it**

- **R9.** A row brings its rule back with one button, under the approvals and re-authentication that hold today.
- **R10.** Several rules can be chosen, also all on a page, and brought back or given another end date together.

**Keep it from growing without end**

- **R11.** A rule is *covered* when another rule in effect names everything it names, for the same reason, and does not
  end earlier. Only names and addresses are compared. Of two rules that name the same, the older one covers the other.
- **R12.** Removing covered rules changes nothing that is out of scope now. The dialog says that the narrower rule is
  gone too if the wider one is brought back later.
- **R13.** A rule that matches no asset is never offered for removal: it still keeps out what discovery finds later.
- **R14.** Nothing is removed without a person.

**Size**

- **R15.** With 200,000 assets, 5,000 rules and one rule that takes out 30,000 assets, the counts of a page of 25 rules
  arrive within 5 seconds and the list itself within 500 milliseconds on the reference machine.

- **R16.** When counting what an exclusion matches runs out of time (15 seconds), saving it answers that the count
  took too long and nothing was saved. A preview and the counts of the list say only that it took too long.

## Acceptance scenarios

1. **Sort by end date** (R7)
   - Given rules that end in 3 days, in 20 days and never
   - When the list is sorted by end date
   - Then the order is 3 days, 20 days, never
2. **Ends within 7 days** (R7, R8)
   - Given the same rules and one that ended yesterday
   - When the filter "ends within 7 days" is on
   - Then only the first is listed
3. **How many machines** (R6)
   - Given `*.shop.example.com` in effect, 3 assets below it, and a reader who may see 2 of them
   - Then the reader's row says 2, and its link lists those 2
4. **A path** (R5)
   - Given a rule for `/checkout` on `shop.example.org`
   - Then its answer has no asset count
5. **Covered** (R11)
   - Given `*.example.com` "Not ours" without an end, and `a.example.com` "Not ours"
   - Then `a.example.com` is covered by `*.example.com`
6. **Not covered** (R11)
   - Given `*.example.com` "Do not scan", or "Not ours" that ends next week
   - Then `a.example.com` "Not ours" without an end is not covered
7. **Another organization** (R6)
   - When a person asks for the count of another organization's rule
   - Then the answer leaves that id out

8. **The count runs out of time** (R16)
   - Given a count that does not finish in time
   - When a person adds "Not ours" for one name or for many, or changes an exclusion to "Not ours"
   - Then the answer is `503 SCOPE_EXCLUSION_MATCH_TIMEOUT`, no exclusion is added and the existing one is unchanged
   - And a preview or the counts of the list answer `503 SCOPE_EXCLUSION_COUNT_TIMEOUT`, without a word about saving

## Permissions and isolation

- Who may do it: reading needs `attack_surface:scope:read`; changing is as today (`scope:write`, `scope:delete`, a recent
  re-authentication to bring something back).
- Data scope: counts, sample names and the asset filter are computed inside the reader's data scope. Rules themselves are
  visible to everybody who may read the scope, as today.
- Another organization: its rules are never counted, named as a cover, or accepted as a filter.
- What could be abused, and what stops it: a count could tell a member with limited access how many assets exist beyond
  their view, so it is computed from their own view. The count query reads the whole inventory, so one request takes at
  most 100 rules and stops after 15 seconds.
- Audit: unchanged; reading writes nothing, every removal and every new end date is audited per rule.

## Data

- Migration: none.
- Size: 200,000 assets and 5,000 rules. The asset names are read once per request and matched by equality on their
  parent domains. The rules of an organization are compared in memory for R11.

## Interface

- `GET /scope/exclusions`: `kinds`, `ends_within_days`, `covered`, `sort` (`created_at`, `expires_at`, `pattern`, with `-`
  for descending); `include=overview` adds `overview` (`ending_soon`, `covered`); a covered row has `covered_by`.
- `GET /scope/exclusions/assets?ids=`: per rule `assets`, `sample`, `open_findings`, `closed_findings`.
- `GET /assets?excluded_by=<rule id>`.

## Out of scope

- One dialog for every way in, and pasting many names: their own specs.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R6, R15 | `postgres`: `TestExclusionMatches_SameAsPatternMatch`, `TestHostSQL_ShortcutChangesNothing`, `TestExcludedByFilter`; `routes`: `TestScopeExclusionList_EndSortAndFilters_DB` |
| R7, R8 | `routes`: `TestScopeExclusionList_EndSortAndFilters_DB` |
| R11 | `scope` (domain): `TestCoveredExclusions` |
| R16 | `routes`: `TestScopeExclusionSave_MatchTimeoutSavesNothing_DB`; `postgres`: `TestExclusionMatches_TimeoutIsNamed` |
| R1 to R5, R9, R10, R12 | web, with the page |
