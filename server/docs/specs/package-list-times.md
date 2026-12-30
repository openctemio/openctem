# When a package list was made

- Status: Agreed
- Design: none

## Problem

A package list is stored with the time of its import only. A list from last
month that is imported today looks like today's: it brings back packages that
were already upgraded, and it could be taken as proof that a vulnerable package
is gone. The platform has to know when a list was made, and what a list can
prove.

It is solved when importing lists in any order ends in the state of the newest
one, and when nothing is called gone without a list that can prove it.

## Terms

- **Source:** the channel a list came through (sensor, CI, SBOM upload,
  findings import, integration).
- **File:** the location the packages were read from (a lockfile, an image
  layer). An SBOM without locations counts as one file.
- **Stated time:** the time the list itself gives. The time of the import is
  never used in its place.
- **Complete:** the list is known to name every package of the file.

## Requirements

- **R1.** Both times are stored, per asset, source and file: the newest stated
  time and the time of the import.
- **R2.** A stated time is never later than the import. Up to five minutes ahead
  counts as the import time (clocks differ); more than that, before the year
  2000, without a time zone or not readable, it is no time.
- **R3.** A list that is older than the newest known list of the same source and
  file changes nothing there: no package, no time. The same list again is
  taken. Other files of the same report are taken.
- **R4.** The result of the import says so: how many files were older, how many
  packages they had, and the time of the known list. The findings of the same
  report are taken in as always, and leaving the packages out closes no finding.
- **R5.** A list without a time is taken. The packages it names have no time
  afterwards; the packages it does not name keep theirs; the known time of the
  file stays.
- **R6.** Two lists at the same time end like one after the other: the newer one
  wins. A list is one step: when an import breaks off, nothing has changed. An
  import and a merge or removal of the same asset wait for each other.
- **R7.** Each source has its own order. A list never removes a package that a
  later dated list of any source named.
- **R8.** Only a complete list with a time can prove that a package is gone. The
  newest such time is stored on its own. Lists that are not complete, have no
  time or were left out as older never move it. A complete list is no proof
  either when another source already has a newer list of the file.
- **R9.** When a list that is no proof itself (not complete, without a time, or
  not taken as proof by R8) removes a package from a file, that file has no proof
  any more, for any source: the complete list may have named the package. When a
  complete list removes it, only complete lists newer than that one stop being
  proof. The removal of a development package proves nothing, because a scan
  setting can leave these out. Every reader that calls a package gone also
  checks that `complete_observed_at` is later than the finding's last sighting: a
  package can have been seen after the complete list without a list that says so.
- **R10.** A partial list removes only packages its own source listed. A list
  that only adds packages moves no time. A report that failed and runs again
  only adds, and proves nothing. Without a time of its own it counts from when it
  was received, the latest it can have been made: received before the known list
  was made, it is older and changes nothing.
- **R11.** Merging assets keeps, per source and file, the newest stated time and
  the newest import. The complete times of all of them are withdrawn: one asset
  may have lost a package after the other's complete list. The next complete list
  proves again. Restoring an asset that was removed brings both times back,
  without the proof when a package could not come back.
- **R12.** The person who imports an SBOM reads in the result when the list was
  made, or that the file does not say, and that a file which does not say that
  it is complete cannot prove that something is gone.
- **R13.** The preview of an import says that the list is older, with the time of
  the known one and the number of files that would stay as they are. The preview
  writes nothing.

## Which time counts

The first one that is there; there is no fallback to the time of the import.

| Source | Stated time |
|---|---|
| SBOM upload | the document's own: `metadata.timestamp` (CycloneDX), `creationInfo.created` (SPDX) |
| Sensor | the end of the scan, as the report gives it (`metadata.generated_at`), not before the job was handed out |
| CI | the report's time, which the runner sets right after the scan, not before the run was registered |
| Integration | the report's time when the integration gives one |
| Findings import | none: the report is made during the import, so its time says nothing about the file |

## Which lists are complete

Only what the source states, or what is certain for the importer. Everything
else is partial.

| Source | Complete |
|---|---|
| Sensor, Trivy, report with full coverage, nothing held for review, branch named (repositories) | yes |
| Sensor, any other tool | no |
| Sensor, partial coverage, a late result, or a default branch that is not known | no |
| SBOM upload, CycloneDX whose `compositions` call the root component and every other part `complete`, every entry readable | yes |
| SBOM upload, any other CycloneDX, and SPDX (the format has no such statement) | no |
| CI (trimmed to the packages of the findings) | no |
| Integration | no |
| Findings import | no |

## Acceptance scenarios

1. **Newer, then older** (R1, R3, R4): a list of yesterday, then one of last
   week. The packages stay as yesterday's list has them; the result names one
   older file and yesterday's time.
2. **No time** (R5): packages named by the list lose their time, others keep it.
3. **From the future** (R2): the list is taken, without a time.
4. **At the same time** (R6): two lists of several files, in any order; the
   newer one wins. An import that breaks off changes nothing.
5. **Complete, then not complete** (R8, R9): a complete list names a package, a
   later list that does not say it is complete leaves it out. The package goes,
   and nothing proves it gone, whichever source sent the lists and in whichever
   order they arrive. The next complete list is the proof.
6. **Two sources** (R7, R9): an older upload does not remove what a later scan
   saw; an undated upload that removes it leaves no proof.
7. **Trimmed list** (R8, R10): removes only its own packages, proves nothing.
8. **Merge, removal, restore** (R11).
9. **Another organization** (isolation): its lists decide nothing here, and a
   list for its asset is refused.

## Permissions and isolation

- Who may do it: unchanged. An SBOM upload needs the permission of the import
  route; reports come from an authenticated sensor or CI run.
- Data scope: unchanged. An asset outside the person's scope answers 404 before
  the file is read.
- Another organization: every statement carries the organization of the
  signed-in principal; the lists refer to the asset together with its
  organization, so a list for another organization's asset cannot be stored.
- What could be abused: the time is written by whoever makes the file. A person
  who may import can state a wrong time and so hide an older list or keep a
  newer one out until a later one arrives; the limits of R2 end that at the time
  of the import. Such a person could already replace the packages, so no new
  right comes with it. A sensor can claim completeness only for its own reports.
- Audit: unchanged.

## Data

- Migration: `asset_software.observed_at` (nullable, no default, no rewrite) and
  the new table `asset_package_lists`. Both directions are safe to repeat.
- Existing data: unchanged, without a time. The next list of each file sets it.
- Upgrade: the migration waits at most 2 seconds for `asset_software`. When the
  table is busy longer, it fails as a whole, changes nothing and can be run
  again.
- Size: one row per asset, source and file. An import adds one lock and three
  short statements on these rows.

## Interface

- `POST /api/v1/components/import`: `observed_at` (null without one),
  `complete`, and `older` when files are left out (`older_lists_skipped`,
  `older_list_packages`, `known_list_at`), also with `dry_run=true`. `written`
  carries the same three.
- Reports: `packages_not_recorded` and `packages_note`.
- Import dialog: "This list was made on {date}.", "This file does not say when it
  was made. Only the time of the import is known.", "This list is older than the
  one from {date}. {count} files were left as they were.", in the preview "… will
  be left as they are.", "This file does not say
  that it is complete, so it cannot prove that something is gone."

## Out of scope

- Keeping removed packages with their history.
- The time of a scanner file imported on the server: the format library sets the
  time of the import; it has to pass the file's own time on first.

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R4 | `internal/infra/postgres` `TestPackageListTimes_OlderListChangesNothing_DB`, `_OnlyTheOlderFileIsSkipped_DB`; `internal/app/ingest` `TestComponentProcessor_ListTimes` |
| R2 | `pkg/domain/software` `TestListTime`; `internal/app/asset` `TestParseSBOM_StatedTime`; `internal/app/ingest` `TestStatedPackageTime` |
| R5 | `_WithoutATime_DB` |
| R6 | `_ParallelLists_DB`, `_LargeListIsOneStep_DB`, `_MergeDuringImport_DB` |
| R7, R9 | `_SourcesAreOrderedOnTheirOwn_DB`, `_RemovalWithdrawsForeignProof_DB`, `_IncompleteRemovalLeavesNoProof_DB`, `_DevelopmentPackagesAreNoProof_DB` |
| R8 | `_CompleteIsTheOnlyProof_DB`; `TestParseSBOM_Complete`; `TestCompletePackageLists` |
| R10 | `_PartialList_DB`, `_AdditionsMoveNoTime_DB`; `tests/integration` `TestSensorInventoryFollowsDefaultBranch`, "a report that runs again only adds, and only when it is not older" |
| R11 | `_Merge_DB`, `_MergeKnownBeatsNone_DB`, `_MergeLeavesNoProof_DB`, `_DeleteAndRestore_DB`, `_RestoreWithAHoleIsNoProof_DB` |
| R4, findings | `tests/integration` `TestSensorInventoryFollowsDefaultBranch`, "an older report leaves the list alone and closes nothing" |
| R13 | `TestPackageListTimes_Preview_DB`; `TestImportSBOM_OlderListIsSaidInThePreview` |
| R12 | `TestImportSBOM_StatedTimeAndCompleteness`; web `sbom-import-dialog.test.tsx` |
| Isolation | `_OrganizationsAreApart_DB` |
