# The findings list opens without counting every match

- Status: Draft
- Design: none

## Problem

Before it shows a page, the findings list counts every matching finding, and counts them again per practice for the
practice switch. With several million open findings the count alone passes the 5 second limit, so the list does not open
at all, although its first rows are found at once. Solved when the list opens at 14 million findings, and a number that
stopped counting is never read as exact.

## Requirements

- **R1.** `GET /findings?count=capped` stops counting at 10,000. Up to 10,000 `total` is exact. Above, `total` is 10,000 and
  `total_capped` is true.
- **R2.** Without the parameter the answer is what it is today: an exact `total` and no new field.
- **R3.** The rows of a page and their order are the same with and without the parameter.
- **R4.** With `count=capped` the practice counts stop at 10,000 each as well.
- **R8.** The practice counts read the matches once when no more than 10,000 match, not once per practice.
- **R9.** The rows of the console's list never wait for the practice counts. The console asks for them in a request of
  their own, after the rows. Without them the practice menu lists Vulnerabilities, Compliance and All.
- **R5.** The console always asks for it and shows "10,000+" wherever the total is shown: the title, the footer, the
  place of an open finding ("3 of 10,000+"), triage, the chips that say what the list leaves out. A bulk action on "all
  matching" is offered as today: only up to its own limit of 10,000. Work for the AI may take more (20,000); the server
  counts it and refuses what is over.
- **R6.** The count reads at most 10,001 matching findings.
- **R7.** An AI application that lists findings gets the same limit, with `total_capped` and a sentence that says the
  number is not exact. What the default filters leave out (`left_out`) is capped the same way, and named in
  `left_out_capped`. The exact figures stay in `finding_stats`.

Paging loses nothing: a page behind row 10,000 is already refused.

## Acceptance scenarios

1. **Small list** (R1, R3): given 25 matches, then `total` is 25, `total_capped` is absent, the rows are the same as without the parameter.
2. **At the limit** (R1): given exactly 10,000 matches, then `total` is 10,000 and `total_capped` is absent. One more: `total` stays 10,000 and `total_capped` is true.
3. **Not asked for** (R2): given 10,001 matches and no parameter, then `total` is 10,001.
4. **Unknown value** (R1): `count=fast` is answered with 400 naming the parameter.
5. **Limited person** (R1): given a member who may see 3 of 10,001 findings, then `total` is 3. Another organization's findings are never counted.
6. **Practices** (R4): given 10,001 findings of one practice and 2 of another, then the counts are 10,000 and 2.
7. **AI application** (R7): given 10,001 matches, then `list_findings` answers `total` 10,000, `total_capped` true and "more than 10,000 findings match".
8. **Console** (R5): the title, the footer and the filter summary say "10,000+"; "Last page" is off; the bulk bar does not offer "all matching".

9. **Few matches, no index** (R8): given 30 matches among 3,000 findings, then the practice counts fetch each finding at
   most once and equal the exact counts.
10. **Slow practice counts** (R9): given counts that never answer, then the rows show, and the list request does not ask for them.

## Permissions and isolation

- Who may do it, data scope, another organization: as today. The count uses the same compiled filter as the rows.
- What could be abused: less than today, the parameter only makes a request cheaper.
- Audit: none, a read.

## Data

- Migration: none.
- Size: 14 million findings. A filter that matches few rows and has no index still reads many, with today's time limit.

## Interface

- API: query parameter `count` (`capped`), response field `total_capped`. Both are additions.
- AI tools: `list_findings` and `get_asset` stop at 10,000 without a parameter. This changes what a script reads as
  `total` when more match.
- Console: "10,000+" as on the Assets list.

## Out of scope

- The figures above the list. They count everything and need prepared figures, a spec of their own. When they run
  out of time the list still shows. The quick views accept `count=capped` themselves
  ([Findings work views](../architecture/findings-work-views.md#capped-counts)).

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3, R6 | `TestFindingListCappedCount_DB` |
| R4 | `TestFindingFacetsCapped_DB` |
| R8 | `TestFindingFacetsCapped_FewMatchesAreReadOnce_DB` |
| R9 | `use-practice-counts.test.tsx` |
| R1, R2 | `TestFindingListCountParam_DB` |
| R7 | `TestMCP_ListFindingsCappedTotal` |
| R5 | `findings` page tests; tests of the drawer, triage, list context, chips and the AI dialog |
