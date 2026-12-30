# A report that could not be saved runs again by itself

- Status: Building
- Design: none

## Problem

A sensor delivers its results, the server accepts them and then cannot save them (a full disk, a fault in the server).
The sealed data is kept, but only a new delivery by the sensor starts it again, and the sensor deletes its copy once the
server accepted. After 7 days the data is gone. Solved when no accepted result is lost to a server fault that was
repaired later.

## Requirements

- **R1.** The server runs a failed report again by itself 1, 6 and 24 hours after it first failed, and once with every
  server version that has not tried it. Then it waits for a person.
- **R2.** A failed report and its sealed data are kept 30 days from its first failure. Running it again does not extend
  that. The two cleanups of the queue use the same 30 days, and the server never starts an attempt of its own after
  them. A report left behind by a stopped server failed when it last changed, so the server does not run an old one
  again; the report and its data are kept 30 days from when it was marked failed.
- **R3.** Every run goes through the checks of a new delivery: the sensor is still trusted and still holds the command,
  the scope, the limits, the queue limit of the organization. While the queue is full the report waits.
- **R4.** A report that was refused, because its sensor is not trusted or no longer holds the run, is not run again by
  the server. The reason is kept as a code: `not_saved`, `sensor_not_trusted`, `run_not_current`.
- **R5.** Parts that were saved are not saved twice.
- **R6.** An old report does not overwrite newer facts:
  - a finding is dated when the report was made, never later than its delivery, and last seen only moves forward
  - what a newer scan recorded on a finding or a branch stays: its scan, tool, branch, commit, texts and proof
  - a finding closed by a newer scan stays closed
  - nothing is closed, marked as gone or removed from a package list because an old report does not list it
- **R7.** A run with a report that failed, or that was saved after a failure, never proves that something is gone.
- **R8.** The report, its jobs and the figure on its step change together. Two servers, or a server and a sensor, that
  start it at the same moment start it once.

## Acceptance scenarios

1. **The fault was repaired** (R1, R5)
   - Given a report of 5 parts of which 3 were saved before the store failed
   - When the server runs it again
   - Then its findings are there, as many as after one clean run, and the run no longer says that results are missing
2. **A newer scan ran meanwhile** (R6, R7)
   - Given a finding that a newer scan closed, one it saw again and one only it saw
   - When the older failed report, which lists the first two, runs again
   - Then the first stays closed, the second keeps the newer sighting and details, and the third stays open
   - And a finding only the old report saw is stored with the time of that report
3. **The sensor was revoked** (R3, R4)
   - Given a failed report whose sensor was revoked while it waited
   - When the server runs it again
   - Then nothing is saved, the reason is `sensor_not_trusted`, and no server version runs it again, also not after the
     sensor is trusted again
4. **An organization with a full queue** (R3)
   - Given failed reports of two organizations, one of them at its queue limit
   - When the server looks
   - Then the other organization's reports run, and the first one's wait

## Permissions and isolation

- Who may do it: nobody starts it; the server does. No route.
- Data scope: as for the delivery itself; findings are written to the report's own organization and assets.
- Another organization: a full queue or a stuck report of one never holds up another's.
- What could be abused: replaying the results of a removed sensor (R3, R4); filling the queue (the limit of a new
  report, at most 100 reports a minute). The reason is a code and never carries words of the report or the database.
- Audit: a refused run has the entry every refused report has.

## Data

- Migrations: five columns on `ingest_reports` (`failed_at`, `fail_reason`, `redrive_count`, `redrive_at`,
  `tried_versions`), nullable or with a constant default, no table rewrite; one partial index over the failed reports,
  built without blocking writes. A nullable column `stranded_at`: when a report left behind was marked.
- Existing data: a report that failed before the upgrade and is still kept runs once after it, unless it was refused. It
  is kept 30 days from its last change.
- Size: failed and expired reports, and finished jobs without a report, are kept 30 days instead of 7. Jobs that were
  saved and reports that expired hold no data; only failed reports keep their sealed data longer.

## Out of scope

- The notice on the run with the reason and the button to run it again: a second change.
- Reports the sensor keeps because the server refused them at delivery.
- Informational matches that are kept as exposures: a match of an old report refreshes their text and last sighting.

## Tests

| Requirement | Test |
|---|---|
| R1, R4 | `postgres`: `TestFailedReportRunsAgain_Plan_DB`, `TestFailedReportRunsAgain_WhoIsDue_DB` |
| R2 | `postgres`: `TestFailedReportRunsAgain_Kept_DB`, `TestFailedReportRunsAgain_UntilItIsNoLongerKept_DB`, `TestStrandedReports_LeftBehindLongAgo_DB`, `TestStrandedReports_KeptFromWhenMarked_DB`; `integration`: `TestIngestV2_ReportLeftBehindLongAgoIsNotSaved` |
| R8 | `postgres`: `TestFailedReportRunsAgain_InOneStep_DB`; `ingest`: `TestV2Replay_FailedReportIsAdmitted` |
| R3, scenario 4 | `ingest`: `TestRunFailedAgain_OneFullOrganizationDoesNotHoldUpTheOthers` |
| R3, R4, scenario 3 | `integration`: `TestIngestV2_FailedReportRunsAgain_RevokedSensor`; `ingest`: `TestV2Process_DroppedReportKeepsItsPayload` |
| R1, R5, scenario 1 | `integration`: `TestIngestV2_FailedReportRunsAgain` |
| R6, scenario 2 | `integration`: `TestIngestV2_FailedReportRunsAgain_AfterANewerScan`; `vulnerability`: `TestEnrichFrom_OldReport` |
| R7 | `ingest`: `TestDecideCoverage`, `TestVAEvidence_LostReportClosesNothing` |
