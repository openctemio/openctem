# A report that could not be saved shows on its run

- Status: Building
- Design: none

## Problem

A sensor sends its results, the platform accepts them and saves them in the background. When saving fails for good, the
job is marked dead and only operators see a figure. The run says the step is done, so a run whose results are missing
looks the same as a run that found nothing.

## Requirements

- **R1.** A step says how many of its reports could not be saved. The step keeps its state: the sensor did its work.
- **R2.** Whatever ended the job, the report is marked failed: refused, out of attempts, a crash while saving, or a
  worker that disappeared on the last attempt. A step that waits for the report goes on with what there is.
  When the server stopped after it marked the job dead and before it failed the report, or while it finished the report,
  it fails the report later: once no job of it waits or runs and nothing changed for 10 minutes.
- **R3.** When the report is sent again and accepted, or runs again by itself
  ([failed-report-runs-again.md](failed-report-runs-again.md)), the figure goes down again.
- **R4.** The figure stays when the failed report itself is cleaned up after 30 days, also when another report of the
  step fails or is sent again later.
- **R5.** It never says why in words of the report or of the database.
- **R6.** When the figure cannot be written, the report is failed all the same and the error is logged. The next report
  of the step that fails counts both.

## Acceptance scenarios

1. **Out of attempts** (R1, R2)
   - Given a run with one step and one report
   - When saving the report fails on the last attempt
   - Then the step is drawn as a warning and says that 1 report could not be saved and results are missing
2. **A crash or a lost worker** (R2)
   - Given a report whose job is marked dead without having told the report
   - When the worker reports the dead job
   - Then the report is failed, the step counts it, and a step waiting for it is planned
   - And a report that was completed meanwhile stays completed
3. **Two reports of one step** (R1)
   - Given two failed reports of one step, each failing at the same time
   - When both are recorded
   - Then the step says 2
4. **Sent again** (R3)
   - Given scenario 1
   - When the sensor sends the report again and it is accepted
   - Then the step no longer says it
5. **Nothing lost** (R1)
   - Given a run whose reports were all saved
   - When a person opens it
   - Then nothing is added to the step

## Permissions and isolation

- Who may do it: whoever may read the run. No new permission.
- Data scope: a count per step, like the findings held for review; no name, no content.
- Another organization: the count is written only to a step of the report's own organization.
- What could be abused: nothing a sensor sends sets the figure; only the platform's own failure does.
- Audit: none; a dropped report already has its entry.

## Data

- Migration: one integer column on `scan_run_steps` with a constant default, no table rewrite.
- Existing data: unchanged. A report that failed before the upgrade is counted only with the next one of its step that fails.
- Size: one count of one step's reports, only when a report fails or is sent again.

## Interface

- Step card and the warnings above the run map: "Web scan: 1 report could not be saved, so results are missing."
- API: `reports_not_saved` on a step of `GET /scan-workflows/runs/{id}` and on a node of its map.

## Out of scope

- Sending a failed report again from the console.
- Reports without a run (they have a sensor page).
- A report that comes in after its sensor lost the job: the job runs again, and that run's report is the one that counts.

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R4, scenarios 1, 3 to 5 | `postgres`: `TestStepReportsNotSaved_DB`; `handler`: `TestRunMapNode_ReportsNotSaved`; web: `run-map.test.tsx` |
| R2, scenario 2 | `integration`: `TestIngestV2_DeadJobFailsItsReport`, `TestIngestV2_ReportOfADeadJobIsFailedAfterARestart`, `TestStrandedReport_RunGoesOnWithoutTheWakeUp`; `postgres`: `TestStrandedReports_DB` |
| R5 | the figure is a number; the texts are the console's own |
| R6 | `postgres`: `TestStepReportsNotSaved_FailedWithoutTheCount_DB` |
