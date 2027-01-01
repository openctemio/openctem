# Exclusions apply to queued and running work

- Status: Building
- Design: docs/architecture/active-probe-gate.md ("Running jobs")

## Problem

A person who excludes a target or a path expects work already queued or running
to follow it, not only new work. It is solved when a new exclusion reaches such
a job within a short time, and nothing the job already found is lost.

## Requirements

- **R1.** A probing job with a target that a new or widened exclusion covers is
  taken back from its sensor and handed out again without that target.
- **R2.** A job with no target left ends with `SCOPE_CHANGED`.
- **R3.** The sensor is told through `cancel_command_ids` in the heartbeat.
- **R4.** A path exclusion narrows the web scope of queued and running jobs. A
  scope is never widened.
- **R5.** A late report for a taken-back job is kept. Results for the targets
  left out follow the out-of-scope rule.
- **R6.** A scope or gate that cannot be read withholds the job.

## Acceptance scenarios

1. **One target excluded** (R1, R3)
   - Given a running job with two targets
   - When one of them is excluded
   - Then the job is taken back, the sensor is told to stop it, and the next
     claim carries only the other target.
2. **Every target excluded** (R2)
   - Given a running job with one target
   - When it is excluded
   - Then the job ends with `SCOPE_CHANGED`.
3. **Path excluded** (R4)
   - Given a queued or running web job
   - When a path on its host is excluded
   - Then the job handed out next denies that path.
4. **Late report** (R5)
   - Given a taken-back job whose sensor still reports
   - When the report covers a target that was left out
   - Then it is not treated as an unknown target.

## Permissions and isolation

- Who may do it: whoever may add or approve an exclusion today.
- Another organization: an exclusion only ever touches jobs of its own
  organization.
- What could be abused, and what stops it: an exclusion only narrows work; it
  cannot widen a job or a web scope.
- Audit: the run records that targets were left out and why.

## Data

- Migration: none.
- Size: the pass reads only running probing jobs of organizations with an
  exclusion newer than the claim, in pages of 500.

## Interface

No new page, API or setting.

## Out of scope

- Stopping one target inside a running tool without stopping the job. That needs
  a change in the sensor.

## Tests

| Requirement | Test |
|---|---|
| R1, R3 | `tests/integration` TestExclusionStopsRunningJob |
| R2 | `tests/integration` TestExclusionOfEveryTargetEndsRunningJob |
| R4 | `tests/integration` TestPathExclusionReachesQueuedJob, TestPathExclusionStopsRunningJob |
| R5 | `internal/app/ingest` TestLateBinding_KeepsTargetsStoppedByExclusion |
| R6 | `tests/integration` TestWebScopeRefreshFailureWithholds, TestPathExclusionRequiringConfinementIsStoredFirst |
