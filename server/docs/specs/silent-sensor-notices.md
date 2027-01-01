# Silent sensor notices

- Status: Building
- Design: none

## Problem

A sensor can be gone for weeks and nobody hears of it: `sensor.offline` goes to
channels once, is not in the events of a new channel, and writes nothing in the
app. An organization without a channel is told nothing at all. Solved when a
sensor silent for a day is seen by someone, once, with or without a channel.

## Requirements

- **R1.** A new channel delivers `sensor.offline` and `sla_warning`.
- **R2.** The upgrade adds both to a channel only when its event list is one the
  product itself wrote. A list a person edited is left as it is.
- **R3.** When an organization's sensor has been silent for 24 hours, its owners
  and administrators (the only people who may manage sensors) get one in-app
  notice, with or without a channel. Sensors found in the same pass share it, so
  an upgrade gives at most one notice per organization.
- **R4.** The notice names the checks paused for want of a sensor. While it is
  still to come, coverage writes no in-app notice of its own about them
  (channels still get the coverage alert).
- **R5.** When the sensor is heard from again, they get one notice. A later
  silence is a new one. A disabled or revoked sensor, a one-shot (CI) runner, a
  sensor that never connected and a suspended organization raise nothing.
- **R6.** Platform administrators get the counts of sensors and organizations,
  with no organization or sensor name, once when it begins and once when it
  ends. A message no channel accepted is sent again.

## Acceptance scenarios

1. **One of five** (R3) - one sensor of an organization is silent for weeks. One
   notice names it; the next pass says nothing; another organization gets
   nothing.
2. **Retired or paused** (R5) - revoking or disabling a silent sensor raises no
   notice, neither then nor as a recovery.
3. **Upgrade** (R2, R3) - an untouched channel gains the two events; an edited
   one does not; long-silent sensors give one notice per organization.

## Permissions and isolation

- Who may do it: nothing to do; recipients are the organization's owners and
  administrators, who alone hold `sensors:write`.
- Data scope: sensor and capability names only.
- Another organization: every notice is written in the sensor's organization.
- What could be abused, and what stops it: a sensor that flaps cannot flood;
  a notice needs 24 hours of silence. No address or key is in a text.
- Audit: unchanged (`sensor.disconnected`).

## Data

- Migration: two nullable timestamps on `sensors` (who was told), and the event
  lists of untouched channels.
- Existing data: long-silent sensors are told once on the first pass.
- Size: one pass a minute over the `sensors` table.

## Interface

In-app notices of type system alert linking to `/sensors`; the platform
administrators' channel.

## Out of scope

- Reminders while a sensor stays silent.
- Shared sensors have no organization notice; they are counted in R6.

## Open questions

| Question | Answer |
|---|---|
| | |

## Tests

| Requirement | Test |
|---|---|
| R1 | `pkg/domain/integration` TestNewChannelHearsAboutAGoneSensorAndACloseDeadline |
| R2 | `internal/infra/postgres` TestOfflineAndSLAWarningBecomeDefaultsOnUntouchedChannelsOnly |
| R3, R5, R6 | `internal/infra/postgres` TestSensorOfflineInAppOncePerOutage_DB |
| R4 | `internal/app/coverage` TestSendAlert_SensorPausesAreLeftToTheSensorNotice, TestSensorOfflineInAppOncePerOutage_DB |
