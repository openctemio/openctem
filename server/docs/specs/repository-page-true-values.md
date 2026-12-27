# The repository page shows only what is known

- Status: Building
- Design: [Branch-only findings](../architecture/branch-only-findings.md),
  [CI runner identity](../architecture/ci-runner-identity.md)

## Problem

A repository that only reports through CI showed values nobody reported: a default branch `main` that does not exist, a
branch with findings marked "Not scanned", a commit author "unknown", the visibility "private". A figure compared with a
branch that was never scanned means nothing. Solved when every value on the page comes from a report, a code host, a
signed token or a person, and a missing value says so.

## Requirements

- **R1.** The scan state and time of a branch come from its last CI run with a report, its last full code scan or the
  last report that saw a finding on it, whichever is known, read when the page is read. Nothing is migrated.
- **R2.** A CI run counts for the scope its results are recorded on: a merge request's run never marks a real branch as
  scanned, and a fork's run marks no branch of the repository.
- **R3.** A run that was judged gives its verdict (Passed, Failed, Warning when the merge check only warns). A scan
  without a verdict is "Scanned".
- **R4.** A report for the commit already stored never removes a stored author or title. A new commit without them has
  none: the author of the previous commit is not shown for it.
- **R5.** The time of a commit is the time it was reported, and the page says "reported".
- **R6.** The repository's detail names a default branch only when a branch is marked default or a code host import named
  it, and a visibility only when a signed CI token or an import said it. Otherwise the value is empty.
- **R7.** Without a known default branch the page says so and offers one action, "Set default branch". The compared
  column is empty then, and also while the default branch has not been scanned.
- **R8.** The compare box is shown for two branches or more.
- **R9.** Counts on the page are the server's totals, never the number of rows loaded.
- **R10.** Settings shows no state for a feature the platform does not know.
- **R11.** A repository can be archived from its Settings tab, with Undo, as in the inventory.
- **R12.** When the code host names another default branch than the one in use, or the default branch was never scanned
  while another one was, the page says so and offers that branch: one click for a scanned branch, the dialog of R15 for
  another one. The notice stays until the default branch has been scanned. Nothing changes by itself.
- **R15.** Whoever may change assets can always set the default branch: in the row of any other branch and in the page's
  menu. The dialog says what changes, offers the scanned branches first, each with its last scan, and takes any other
  name. A name that was never scanned is asked about once more in the same dialog, and never refused. A choice a person
  made stays when a later report or the code host names another branch.
- **R14.** "Compared with default" shows a difference only when the server says that both branches can be compared. Otherwise it says "Not comparable" with the reason, in the muted colour, never a better figure. A reason the page does not know reads "Reason not known"; without the server's word there is no figure.

## Acceptance scenarios

1. **CI only** (R1, R3): given a repository with one branch `uat` and a judged run, then the branch is Passed or Failed
   with the run's time, although nothing was ever stored on the branch.
2. **Merge request** (R2): given a merge request's run from `feature`, then `feature` stays as it was and the merge
   request's own scope is scanned.
3. **Fork** (R2): given a run of a fork on a branch called `main`, then the repository's `main` is not scanned.
4. **Another organization** (R1): a run of another organization never gives a branch its state.
5. **Run without a report** (R1): a job that only asked for a token does not count as a scan.
6. **Sensor only** (R1, R3): given findings reported on a branch without a CI run, then it is Scanned at the last report.
7. **Never scanned** (R1): a branch known only from an import is "Not scanned".
8. **Filter and sort** (R1): the `scan_status` filter and the `last_scanned_at` sort of the branch list use the same
   state the rows show.
9. **Same commit again** (R4): author and title stay. **New commit without them** (R4): both are empty.
10. **Default unknown** (R6, R7): the detail has no default branch, the page says "Default branch not known", the
    comparison column is empty. After an administrator sets it, it is shown.
11. **Visibility** (R6): unknown for a repository made by ingest; the token's value after a CI run that says it.
12. **Many branches** (R9): with 1,000 branches the tab counts 1,000 and the list is paged.
13. **The code host disagrees** (R12): a person chose `master`, the code host says `main`: the page asks, the default stays
    `master` until somebody clicks.
14. **Default never scanned** (R12): `aaa` is the default and was never scanned, `main` was: the page says both and offers
    `main`. With a scanned default it says nothing.
15. **Change a right-looking default** (R15): `main` is the default and was scanned, no notice: the row of `develop` offers
    "Set default branch". Without the right to change assets nothing offers it.
16. **Mistyped name** (R15): `devlop` was never scanned: the dialog says so and names the branch that was. Corrected to a
    scanned name, it asks nothing more.
17. **Change back** (R12, R15): after a wrong name the notice offers the scanned branch with one click.
18. **More branches than the page lists** (R12, R15): of 25 branches the 25th is the default and was scanned: no notice. A
    typed name is looked up on the server, whole and case-sensitive: the 25th branch is set by its id without a question
    when it was scanned, `develop` is asked about when only `develop-old` exists.
19. **Not read is not "never scanned"** (R12, R15): while the default branch is not read, or could not be, there is no
    notice about it. A name that could not be looked up says so, and nothing is set.

## Personal data

The author of a commit is personal data. OpenCTEM does not collect it today: no signed CI token carries a commit's
author, title or time (GitHub's and GitLab's name the person who started the job), and the runner's report has no field
for them. A code host's push event does carry them; they are not read. Collecting them needs a decision, a word in the
documentation and a field in the report.
