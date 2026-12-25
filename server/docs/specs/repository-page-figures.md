# The figures on a repository's overview

- Status: Agreed
- Design: none. Follows [Branch-only findings](../architecture/branch-only-findings.md)

## Problem

The overview of a repository counts the rows it happened to load. A repository with 203 findings says "20 total
findings", and its critical, high and overdue figures are counted from the same 20 rows. Components always say "scan to
build SBOM", also when the package list is known. The activity list is made up from the loaded findings: a fixed finding
carries the date it was found, and the person it is assigned to is named as the one who found it. A branch
that was never scanned shows 0 findings, which reads as clean.

Solved when every figure on the overview is the server's count for the whole repository, opens a list with the same
number of rows, and says "Not known" when nothing was reported.

## Requirements

- **R1.** Critical and high, open findings and SLA overdue are the server's counts of the repository's open findings,
  never the number of rows loaded.
- **R2.** Each figure counts what the reader may see, with the same rights as the findings list, and opens the list it
  counts. The findings of a repository that is out of scope are counted on its own page, as on every asset page.
- **R3.** "Critical and high severity findings" lists the five first open critical and high findings of the whole
  repository. "No critical or high severity findings" is shown only when the server counted none and the default branch
  was scanned. Scanned means what it means for a branch (`branchScannedSQL`), not a rule of its own. When only another
  branch was scanned, or the default branch is not known, the page says that instead.
- **R4.** The counts of a branch, in total and per severity, are the open findings that are open on that branch. A
  finding open on two branches counts on both, one without a branch (an import, a person) on none. The page never shows
  the sum of branches as the total, and names the branch the counts belong to. The branch list, the default branch card
  and the findings list filtered by the branch agree.
- **R5.** The counts of a branch that was never scanned are "Not known", never 0. In the branch table that is the
  empty cell every table uses, with the reason as its title.
- **R6.** The number of branches and of passed branches counts every branch. The list holds up to 100, the default one
  first, and says so when there are more. The findings of a branch outside the list are found by its name, never all
  findings of the repository under the name of one branch.
- **R7.** Components shows the packages in use and how many of them have an open finding, counted when the page is read.
  Without a package list it says "Not known". A reader without the right to see components does not see the figure.
- **R8.** Activity shows recorded changes of the repository with their own time and source. Nothing is derived from the
  findings. Without a recorded change it says so.
- **R9.** The language is the one the server names (`language`). Without one nothing is shown.
- **R10.** While a figure is loading or its read failed, the page shows that, never 0 and never "Not known".
  The same for a list: "none" is said only when the server answered it. A branch in the address that is being looked up,
  could not be read or does not exist is each said as such.
- **R11.** "Last scan" is the newest scan of the repository or of any branch. A CI run is recorded
  on both, except when the repository has no details of its own yet; then only the branch knows.

## Acceptance scenarios

1. **More than one page** (R1): given 203 open findings with 45 critical, 60 high and 31 overdue, then the overview says
   105, 203 and 31.
2. **Same number behind the link** (R2): when a reader opens each figure, then the list has that many rows.
3. **Limited reader** (R2): given a finding the reader may not see, then it is in no figure. A repository outside the
   reader's data scope answers 404.
4. **Out of scope** (R2): given a repository marked out of scope with 12 open findings, then its page says 12.
5. **Hidden behind the first page** (R3): given 25 medium findings with a higher priority and one high finding, then the
   high finding is listed.
6. **Closed ones** (R1, R3): an accepted risk and a false positive are in no open figure and not in the list.
7. **Two branches** (R4): given a finding open on `main` that is reported on `feature/a` afterwards, then both count it.
8. **Fixed on one branch** (R4): given it is then fixed on `main`, then only `feature/a` counts it.
9. **Closed by a person** (R4): given it is marked as a false positive, then no branch counts it.
10. **Never scanned** (R5): a branch known only from an import has "Not known" in place of its counts. A scanned branch
    without findings has 0.
11. **Without a branch** (R1, R4): given 10 open findings on `main` and 3 from an import without a branch, then the total
    is 13, the card of `main` says 10 and names `main`. Given a repository without any branch and those 3, then the total
    is 3 and there is no branch figure.
12. **Only another branch scanned** (R3): given no critical or high finding, `feature/a` scanned and the default `main`
    never, then the page does not say that there are none; it says that `main` was not scanned.
13. **Many branches** (R6): with 120 branches of which 70 passed, the hint says 70 passed.
14. **Components** (R7): given 340 packages, 12 of them with an open finding, then the page says 340 and 12. When the last
    finding of one package is closed, it says 11 at the next read, without a new scan.
15. **No package list** (R7): "Not known". **No right to see components** (R7): no figure and no failed request.
16. **Activity** (R8): given the default branch was changed at 10:00 by the code host, then that is what is shown, at
    10:00. Given findings and no recorded change, then "No changes yet".
17. **Language** (R9): `Go` from the server is shown; a repository without one shows nothing.
18. **Failed read** (R10): when the counts cannot be read, the figures show the error and the rest of the page works.
19. **Another organization** (R2, R4, R7): its repository, branches, packages and changes answer 404 or are empty.
20. **Only the branch knows** (R11): given no scan date on the repository and a run on `uat` 9 hours ago, then the header says
    9 hours ago.
21. **The parts agree** (R1, R4): given a repository with 45 open findings, all on the default branch (2 critical, 17 high,
    22 medium, 3 low, 1 informational), then the figure, the card of the branch and its legend add up to the same 45, and
    the legend leaves no severity out.
22. **Another language** (R8): the value of a recorded change reads in the language of the reader.
23. **Default branch not read** (R3, R10): given its read failed, then the page says that it could not be read and does not
    say that there are no critical or high findings. While it is read, neither is said.
24. **Branch in the address** (R6, R10): given `?branch=gone`, then the findings tab says that the repository has no such
    branch and leads back to all branches. A failed lookup shows the error with "Retry", one that is running a
    placeholder. None of them says that there are no findings.

## Permissions and isolation

- Who may do it: nobody gets a new right. Findings need `findings:read`, components `components:read`, changes and
  branches `assets:read`, as today. A figure the reader may not read is left out.
- Data scope: the counts go through the same read as the findings list, so the data scope and the rules for pentest
  findings apply to the figures too.
- Another organization: 404 for the repository, as today.
- What could be abused, and what stops it: a count can tell a reader that a finding exists that they may not open. The
  figures of the repository come from the read behind the list. The stored counts of a branch are answered only to a
  reader who may see the repository, and the data scope is decided per asset.
- Audit: none, the page only reads.

## Data

- Migration: none.
- Existing data: unchanged. The counts of a branch are the stored ones: since the migration
  `branch_counts_from_occurrences` they follow every branch a finding is open on
  ([Branch counters](../architecture/deduplication.md)).
- Size: no new query. The page asks for one count of the repository's findings instead of loading 20 of them.

## Interface

- `GET /findings/stats?asset_id=…&state=open&out_of_scope=include&sla_breakdown=true`: exists, R1.
- `GET /findings?asset_id=…&state=open&severity=critical,high&out_of_scope=include&per_page=5`: exists, R3.
- `GET /repositories/{id}/branches`: exists, unchanged. The page shows no count for a branch the server calls not
  scanned.
- `GET /components/summary?asset_id=…`: exists, `packages` and `vulnerable_packages`, R7.
- `GET /assets/{id}/changes`: exists, R8.

Wording: "Not known", "No package list received", "No changes yet", "{count} open findings".

Requests: the overview asks for the counts, five findings, the branches, the components and the changes. The read of 20
findings goes away. A branch list that holds every branch also answers how many passed and
which was scanned last; only a repository with more than 100 branches costs two more requests.
The other scanned branches are asked for only when the default one was never scanned.

## Out of scope

- The scan state and time of a branch, and the default branch and visibility: `repository-page-true-values`.
- A feed of every finding opened or fixed in a repository.

## Open questions

| Question | Answer |
|---|---|
| `component_count` and `vulnerable_component_count` on the repository are written only when a package list arrives, so the second one stays too high after a fix, and an API client can set the first. Use them, or the live count? | The live count, which the component list shows too |
| An empty package list and no package list look the same to the server. | "Not known" for both |
| Should activity also list CI runs? | No, recorded changes only. The CI/CD card shows the runs, to those who may see them |

## Tests

| Requirement | Test |
|---|---|
| R1 to R8, R10 | web: `repository-overview.test.tsx`, `asset-timeline.test.tsx`, `repository-workspace-vi.test.tsx` |
| R5, R6, R9, R11 | web: `repository-workspace.test.tsx` |
| R4 | server, exists: `branch_counts_occurrences_db_test.go`, `branch_finding_counts_test.go` |
