# A scan counts for what it did

- Status: Building
- Design: [RFC-051](../rfcs/RFC-051-ci-runner-identity-and-gate.md)

## Problem

One tool can do several kinds of scan. Coverage and the gate counted a run for
every kind its tool can do, so a job that only scanned infrastructure code made
dependencies read "Up to date". It is solved when a kind counts only if a run
did it, and the platform says so when it does not know.

## Words

- **Kind**: code (`sast`), dependencies (`sca`), secrets, infrastructure code (`iac`).
- **Done**: the results name the kind, or the tool does only this kind; and the scan did not fail.
- **Not known**: the tool can do the kind, and its results do not say what it did.
- **Not done**: everything else.

## Requirements

- **R1.** Coverage counts a kind as fresh or stale only when it was done. A kind that is not known reads "Not known" and is listed with the gaps. An older scan that did the kind wins over a newer one that does not say.
- **R2.** An expected kind that no job of a shared run did is missing, and the reason names the kind and the step to take.
- **R3.** An expected kind that is not known gives a note that never blocks. This is what an uploaded file gets that does not name the scan. Every runner the platform accepts (0.4.0 and later) names it.
- **R4.** A kind whose scan failed has the reason of the failure and no second one.
- **R5.** A failure carried from an earlier attempt ends when the kind itself is done, or with a new pipeline. An uploaded file that does not name the scan ends nothing, unless its tool does only this kind. The reason names the job to run again.
- **R6.** Jobs that report in separate runs are read together when the signed tokens name the same pipeline and commit. While another job can still bring the kind, its absence is a note, and Coverage shows the gap.
- **R7.** Judging a run again later gives the same answer about its scans.
- **R8.** A scan by a sensor follows the same rules, by what its report says.

## Acceptance scenarios

1. **One of two kinds** (R1, R2): Given a tool that can do dependencies and infrastructure code, when a shared run did only infrastructure code, then dependencies are not fresh in Coverage and an expected dependency scan is missing.
2. **Results that do not say** (R1, R3): Given an uploaded file that does not name the scan, when the tool can do several kinds, then Coverage reads "Not known" and the gate adds a note.
3. **A tool of one kind** (R1): Given a secret scanner whose results name no kind, when the run is judged, then secrets count as done.
4. **Failed scan** (R4, R5): Given a failed dependency scan, when only the infrastructure job runs again, then the failure stays; when the dependency job runs clean, then it ends.
5. **Separate runs** (R6): Given the infrastructure job reported first, when the dependency job of the same pipeline reports, then the note is gone.
6. **Runs from before the upgrade** (R1): Given a stored run whose results name a kind, when Coverage is read, then only that kind counts.
7. **Sensor scan** (R8): Given a task for infrastructure code, when its report is stored, then only that kind is fresh.
8. **Another organization** (R1): Given another organization has a tool of the same name, when Coverage is read, then that tool is not used.

## Permissions and isolation

- Who may do it: as today; no permission changes.
- Data scope: as today for Coverage and runs.
- Another organization: every query filters on the organization; the tools read are the platform's and the organization's own.
- What could be abused, and what stops it: what a job reports is its own statement, as before. The reasons carry fixed text and catalogue names, no text from the job.
- Audit: unchanged.

## Data

- Migration: none. The tool label of a run says whether its results named the kind.
- Existing data: read by the same rules, nothing is rewritten.
- Upgrade: a blocking policy can turn a project red when a shared run did not do an expected scan. The changelog says so and what to do.

## Interface

Coverage state "Not known" with one sentence that explains it. Two new notes and a clearer text for "Expected scan missing" on a run, in its check and in its comment.

## Out of scope

- Proof by the platform that a job did the scan it reports.
- Automatic closing of findings: it already used what a run did, and does not change.

## Tests

| Requirement | Test |
|---|---|
| R1, R8 | `postgres.TestCoverageObservations_WhatTheScanDid`, `postgres.TestCoverageObservations_SensorScan`, `postgres.TestReportLabel_SameTablesAsIngest` |
| R2, R3, R6 | `postgres.TestExpectedScanGaps_WhatTheScanDid` |
| R4, R7 | `cirun.TestEvaluate_ScanGaps`, `cirun.TestWithoutFailed` |
| R3, R5 | `postgres.TestClearCarriedCapabilities_WhatTheReportDid`, `ingest.TestReportStatesTechnique_CIRunner` |
| R1 | `cirun.TestComputeCoverage_Unknown`, `cirun.TestSanitizeTools_Stated` |
| R1 to R6, whole path | `integration.TestCIWhatARunScanned` |
