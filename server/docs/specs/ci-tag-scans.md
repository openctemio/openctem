# CI scans of tags

- Status: Building
- Design: [RFC-051](../rfcs/RFC-051-ci-runner-identity-and-gate.md)

## Problem

A pipeline that runs on a tag push (a release build) can start a run, but its results are refused, because the report
names no branch. Teams that scan release builds see a failed job and no results. Solved when a tag's scan is stored,
judged and visible, without changing what the organization counts as findings.

## Requirements

- **R1.** A run started by a tag push stores its results on a scope of its own, `tag:<name>`. Git allows no
  colon in a branch name, so no branch, protected or not, can share it.
- **R2.** A finding seen only on a tag is branch-only: it is shown on the run and with the "Only on a branch" filter, and
  left out of totals, SLA, notifications, suggestions, groups and alerts.
- **R3.** A tag run never closes or reopens a finding, and never writes the repository's package list.
- **R4.** The merge check compares a tag run with the repository's default branch, as for any branch that does not count.
- **R5.** The run page and the verdict name the tag, not an empty branch.
- **R6.** A secret found on a tag is raised at once, as on any other branch of the repository.
- **R7.** The repository's Branches tab lists scanned tags, marked "Tag".
- **R8.** A tag's scope is retired when the code host no longer has the tag, or when it was not scanned for the branch
  retention period (30 days by default). A retired scope leaves the Branches tab's default view.
- **R9.** Retiring deletes no finding. One seen only on that tag becomes stale, not fixed, keeps its history and its
  place ("Tag v1.2.0, removed"), and is found with the "Only on a branch" filter. A new scan of the tag brings it back.

## Acceptance scenarios

1. **Tag scan stored** (R1, R2, R5): given a repository scanned on `main`, when a run for tag `v1.2.0` uploads a finding
   `main` does not have, then the upload is applied, the finding is branch-only on `tag:v1.2.0`, and the default list,
   SLA and notifications do not include it.
2. **Known finding** (R2): given `main` has the finding, when the tag's run reports it, then there is one finding with
   two places, and it still counts.
3. **Clean tag scan** (R3): given an open finding on `main`, when a tag's full scan does not report it, then it stays open.
4. **Packages** (R3): a tag's packages stay on the run and its result says so.
5. **Refused:** a tag the connection's rules do not list gets no run; a fork's tag event is treated as a fork event.
6. **Name clash** (R1, R2): a tag and a branch with the same name keep separate results. With a protected branch called
   `tag/v2`, a finding of the tag `v2` is still branch-only, and the branch is unchanged.
7. **Tag deleted** (R8, R9): an import no longer sees `v1.2.0`: its scope is retired, its finding is stale and still
   opens with its history; a finding `main` also has is unchanged.
8. **Import failed** (R8): the code host cannot be read, or the list is cut short: nothing is retired.
9. **Another organization** (R1): its repository of the same name is unchanged.

## Permissions and isolation

- Who may do it: a job the CI connection admits. No new permission.
- Data scope and other organizations: as for every CI run; a run outside the scope answers 404.
- What could be abused: anyone who may push a tag can store findings on it. They stay branch-only and settle nothing.
- Audit: the existing run and upload events, which name the tag.

## Data

- Migration: one nullable column on the branch row (when it was retired). One branch row per scanned tag.
- Existing data: unchanged.
- Size: a repository with thousands of scanned tags is the case to measure on the branch list and the retiring job.

## Interface

Run page and lists show `v1.2.0` with the word "Tag" / "Thẻ". No setting.

## Out of scope

- Letting tags count as findings (see "Branches that count").

## Open questions

| Question | Answer |
|---|---|
| Show tag scopes in the repository's Branches tab? | Yes, marked "Tag" (R7) |

## Tests

| Requirement | Test |
|---|---|
| R1 to R4, R6 | `TestCITagScan` (`server/tests/integration`), scenarios 1 to 6 and 9 |
| R3 | `TestCIInventoryFollowsDefaultBranch`, case "tag" |
| R1 | `TestReportBranch` (`server/pkg/domain/cirun`) |
| R5 | `run-ref.test.ts` (web) |
| R7 to R9 | next pull request: branch list, retiring by import and by age, a failed import, another organization |
