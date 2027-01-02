# Where a sensor stands

- Status: Building
- Design: [sensors](../architecture/sensors.md#where-a-sensor-stands)

## Problem

A finding that a sensor inside the office saw, and one that a sensor on the
internet saw, look the same. A person cannot tell whether a stranger could see
the problem too. It is solved when every new finding says from where it was
scanned, and when nothing is called the view from outside without a person
having said so.

## Requirements

- **R1.** A sensor has a position: `inside`, `outside` or not known. Approving
  a new sensor asks it, with Inside the network chosen.
- **R2.** The platform's own sensor that comes with an install starts as
  `inside`.
- **R3.** Sensors that exist before the upgrade stay not known, and their
  details offer one link to say it. It is never a reason for attention.
- **R4.** A person who manages sensors can set it, for a shared sensor only a
  platform administrator with a reason and a fresh code. Each change is in the
  audit log with the earlier value.
- **R5.** The position is copied to a job when the sensor takes it. Moving the
  sensor does not change what its earlier jobs are labelled.
- **R6.** Each source of a finding says "Scanned from inside the network",
  "Scanned from the internet" or "Not known where this was scanned from". When
  a source saw it from both sides, it says both.
- **R7.** Not known never counts as outside, and the platform never guesses.
  What a sensor says about its own position is ignored.
- **R8.** The findings list can show what was seen from the internet.
- **R9.** Merging two findings keeps from where each was seen.

## Acceptance scenarios

1. **Approve a new sensor** (R1)
   - Given a pairing request
   - When a person approves it without touching the question
   - Then the sensor is `inside`, and the audit entry of the approval says so
2. **A sensor is moved while it works** (R5)
   - Given a sensor set to `inside` that took a job
   - When it is set to `outside` and the job's results arrive
   - Then the finding says "Scanned from inside the network"
3. **An existing sensor** (R3, R7)
   - Given a sensor from before the upgrade
   - When it reports a finding
   - Then the finding says "Not known where this was scanned from", and the
     filter of what was seen from the internet does not show it
4. **A sensor claims a position** (R7)
   - Given a sensor set to `inside`
   - When its heartbeat and its report say `outside`
   - Then nothing changes
5. **Re-pair** (R1)
   - Given a sensor set to `outside`
   - When it is re-paired
   - Then the question is not asked and it stays `outside`

## Permissions and isolation

- Who may do it: `sensors:approve` at the approval, `sensors:write` afterwards;
  for a shared sensor the console right to manage platform sensors, with the
  step-up of every fleet action.
- Another organization's sensor, and a shared one on the organization's route:
  404. The filter reads only the organization's own sightings.
- What could be abused: a captured sensor that calls itself outside to make
  findings look exposed (ignored, R7); a person who moves a sensor to hide that
  something is seen from the internet (audited with the earlier value, and what
  was seen before stays).
- Audit: `sensor.pairing_approved` (with `position`), `sensor.updated`,
  `shared_sensor.position_changed`, and the issue of an enrollment token.

## Data

- Migrations `20270101074910` to `20270101074912`: nullable columns on
  `sensors`, `instance_enrollment_tokens`, `commands` and `finding_sightings`,
  and one partial index built without a write lock.
- Existing data: unchanged, all not known.

## Interface

- `PUT /api/v1/sensors/{id}/position`, `position` in the approval and in the
  sensor; `POST /api/v1/admin/shared-sensors/{sensor_id}/position`;
  `scanned_from` in a finding's sightings; the filter `seen_from_outside`.
- `bootstrap-admin sensor-token -position inside|outside`; `-from-env` means
  `inside` when it is not given.

## Out of scope

- Bringing in results from a scanner on the internet. Its reports will always
  be `outside`.
- Changing any exposure figure: none reads a sensor's position today.
- A hint when a sensor set to outside reports private addresses.

## Tests

| Requirement | Test |
|---|---|
| R1 | `internal/app/sensorpairing` `TestPairing_ApproveSetsPosition_DB`; `sensor-pairing-steps.test.tsx` "asks where the sensor stands" |
| R2 | `internal/tools/bootstrapadmin` `TestTokenPosition`; `internal/app/sensorpairing` `TestInstanceEnrollment_TokenSetsPosition_DB` |
| R3 | `internal/infra/postgres` `TestSensorPositionMigration_LeavesRowsUnknown_DB`; `sensor-detail-sheet.test.tsx` "where the sensor stands" |
| R4 | `internal/infra/http/routes` `TestSensorPosition_Routes_DB`, `TestSharedSensorPosition_Routes_DB`; `internal/infra/postgres` `TestSetSensorPosition_OnlyOwnLiveSensor_DB`; `shared-fleet-panel.test.tsx` "where a shared sensor stands" |
| R5 | `internal/infra/postgres` `TestSightingPosition_KeptWhenTheSensorMoves_DB`, `TestSightingPosition_RepeatsCountOnce_DB` |
| R6 | `internal/app/ingest` `TestReceiptVantage`; `internal/infra/postgres` `TestSightingPosition_ByVantage_DB`; `finding-seen-by.test.tsx` "says from where each source reported it" |
| R7 | `internal/infra/postgres` `TestSightingPosition_UnsetNeverCountsAsOutside_DB`; `internal/infra/http/routes` `TestSensorPosition_SelfDeclaredIgnoredAndStampedOnClaim_DB` |
| R8 | `internal/infra/postgres` `TestSightingPosition_FilterTenantAndPlan_DB` |
| R9 | `internal/infra/postgres` `TestSightingPosition_MergeKeepsBothSides_DB` |
