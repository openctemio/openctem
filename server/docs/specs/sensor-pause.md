# Pausing a sensor

- Status: Building
- Design: none

## Problem

A person who wants a sensor to rest (maintenance, a busy host, a quiet
period) can only disable it. Disabling stops at once: the jobs the sensor
holds are taken back and the results of its running work are refused. There is
no end time and nobody can see why it was done.

## Requirements

- **R1.** A paused sensor gets no new job through any path: both transports,
  target selection, zones and the shared fleet.
- **R2.** The jobs it holds finish and their results are accepted, through the
  usual signature, lease and scope checks. A result for a job it was never
  given is not accepted while it is paused.
- **R3.** A pause may have an end time. The sensor takes work again from that
  moment without waiting for a background job, whether or not it is online. The
  database clock decides.
- **R4.** A pause may have a reason (plain text, at most 200 characters), shown
  inside the organization with who paused and until when.
- **R5.** Pause and resume need `sensors:write` and are audited, also when the
  end time resumes the sensor.
- **R6.** Disabling, revoking and removing keep stopping at once, also for a
  paused sensor.
- **R7.** A scan whose only sensor is paused says so.
- **R8.** The instance administrator's pause of a shared sensor is the same
  pause.

## Acceptance scenarios

1. **Running job** (R2): a sensor runs a job, is paused, reports the result;
   the result is stored.
2. **No new work** (R1): a paused sensor polls and claims; it gets nothing, and
   is not selected for a new scan.
3. **End time** (R3): the end has passed and no background job ran; the sensor
   gets work.
4. **Refusals** (R4, R5): a member or viewer without `sensors:write` gets 403;
   another organization gets 404; an end in the past or a reason that is too
   long gets 400; a disabled or revoked sensor cannot be paused.
5. **Never given** (R2): a paused sensor sends results on its own; it is told
   to try again later and nothing is stored.
6. **Revoked while paused** (R6): it is cut off at once.
7. **Two people** (R4): the later end and reason stand; the sensor stays
   paused since the first.
8. **Person deleted** (R4): the sensor stays paused with no name.
9. **Only sensor paused** (R7): readiness, the waiting task and a run that gave
   up waiting say the sensor is paused.

## Permissions and isolation

- Who may do it: `sensors:write`. Shared sensors: the instance administrator,
  in the console, with the existing step-up.
- Data scope: sensors are configuration of the organization; none.
- Another organization: 404. A shared sensor is 404 on organization routes.
- What could be abused, and what stops it: a stolen key still signs in while
  the sensor is paused, so pausing is not the answer to a leak; revoking is,
  and stays immediate. A paused sensor cannot add results outside jobs it was
  given before.
- Audit: `sensor.paused`, `sensor.resumed` (by a person or by the end time),
  `shared_sensor.paused`, `shared_sensor.resumed`.

## Data

- Migration: four nullable columns on `sensors` (`paused_at`, `paused_until`,
  `pause_reason`, `paused_by`), a `NOT VALID` length check and a partial index.
- Existing data: unchanged. A server of an older version ignores the columns,
  so a paused sensor would take work again after going back to it.
- Size: sensors are few; the dispatch condition reads the sensor's own row.

## Interface

`POST /api/v1/sensors/{id}/pause` with `{"until": "<RFC 3339>", "reason":
"..."}`, both optional; `POST /api/v1/sensors/{id}/resume`. The sensor answer
has `paused_at`, `paused_until`, `pause_reason`, `paused_by_name` while it is
paused. A name that is an e-mail address is returned as the part before the `@`. The heartbeat of a paused sensor answers as usual with no waiting
work. Disable and enable stay in the API and mean "stop at once".

## Out of scope

- The pause dialog and the list (the web change that follows).
- A new word on the sensor protocol for "paused".

## Open questions

| Question | Answer |
|---|---|
| How long does a job bound to a paused sensor wait? | The usual unclaimed timeout; the run then says the sensor is paused. |

## Tests

| Requirement | Test |
|---|---|
| R1 | `internal/infra/postgres`: TestClaim_PausedSensorGetsNoNewWork, TestSharedClaim_PausedSensorGetsNoNewWork, TestSensorSelection_LeavesOutPaused, TestSensorPause_EveryDispatchPathFiltersPaused |
| R2 | `internal/app/sensor`: TestPauseSensor_RunningJobFinishes; `internal/app/ingest`: TestBind_PausedSensor |
| R3 | `internal/infra/postgres`: TestExpirePauses_ClearsOnlyThoseThatRanOut, TestClaim_PausedSensorGetsNoNewWork |
| List and zones | `internal/infra/http/handler`: TestSensorResponse_PausedSensorIsPaused, TestFleetSummary_PausedAndRemoved; `internal/infra/postgres`: TestSensorRead_EndedPauseByDatabaseClock, TestScanZoneRepository_CoveragePausedSensors; `internal/app/scanzone`: TestCoverageWarnings_PausedSensors |
| R4 | `internal/infra/postgres`: TestPauseSensor_AgainReplacesEndAndReason, TestPauseSensor_StaysWhenThePersonIsDeleted; `internal/infra/http/routes`: TestSensorPauseRoutes_DB |
| R5 | `internal/infra/http/routes`: TestSensorPauseRoutes_DB; `internal/app/sensor`: TestPauseSensor_Refusals, TestExpirePauses |
| R6 | `internal/app/sensor`: TestPauseSensor_Refusals |
| R7 | `internal/app/scan`: TestWorkflowReadiness_SensorPaused; `internal/app/command`: TestSensorPlacement_Paused; `pkg/domain/sensor`: TestComputeToolAvailability_Paused; `internal/infra/postgres`: TestAbortUnclaimedRuns_NamesPausedSensor |
| R8 | `internal/infra/http/routes`: TestAdminSharedFleet_Routes_DB |
