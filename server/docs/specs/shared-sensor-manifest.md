# A shared sensor registers its manifest and its config report

- Status: Building
- Related: [RFC-033](../rfcs/RFC-033-sensor-manifest.md), [RFC-100](../rfcs/RFC-100-shared-sensors.md),
  the protocol in `api/openapi/sensor-protocol-v2.yaml`

## Problem

`PUT` and `GET /api/v2/sensor/manifest` and `PUT /api/v2/sensor/config-report` answered a
shared sensor `403 scope-denied`. A shared sensor therefore never registered what it is, sent
both again after every heartbeat that asked for them, and the installation had nothing to show
about it.

## Requirements

- **R1.** A shared sensor (scope `instance`, no organization) registers its manifest, reads its
  manifest state and stores its config report on these routes.
- **R2.** The row written is the row of the sensor that the key names. A body with a top-level
  `sensor_id` that names another sensor is `403 scope-denied`.
- **R3.** The limits are those of an organization's sensor: 256 KiB for a manifest, 64 KiB for a
  config report, the same sanitizing, the same number of manifest versions kept and one report
  per sensor.
- **R4.** The rows have no organization. No read made for an organization returns them: every one
  of those reads compares the organization with `=`.
- **R5.** A sensor that registers what its heartbeat already reports can claim the same jobs,
  fetch the same feeds and get the same secrets as before. The capability list is read from a
  manifest as for an organization's sensor (the names and capabilities of the installed tools
  are part of it), sanitized against the platform's catalog only, never an organization's. The
  sensor's grant still bounds what it claims. The grant is also the upper bound of the list
  itself: a capability that the grant does not allow is not stored from a manifest or a
  heartbeat. If the grant cannot be read, nothing is stored. The features that the platform
  itself asks a sensor for (the isolation and egress features) stay in the list when the sensor
  reports them: a grant limits kinds of work, and those are reports about how the work runs.
  Every reader of a shared sensor's stored list that hands it something (the feed relay
  and lookup jobs) applies the grant as it is now, so a narrowed grant counts at once, before
  the next report.
- **R6.** Nothing is recorded in an organization's catalog or events, and no organization is
  notified.

Two parts of a manifest are deliberately not used for a shared sensor:

- its **posture**. It is not stored. A shared sensor that calls itself confined does not become eligible for
  provider-class secrets. It serves several organizations, and its own word about its sandbox
  does not earn it their secrets.
- its **tool contracts**. They do not narrow a report or a job.

A change of either is a decision of its own.

## Console reads

- **R7.** An administrator with `platform.sensors.read` reads a shared sensor's current
  manifest and its config report on
  `GET /api/v1/admin/shared-sensors/{sensor_id}/manifest` and `/config-report`. The answers are
  those of the organization's sensor page, so a setting's value is never in them. A sensor of an
  organization is `404` here.

## Not in this change

The console page that shows them.

## Threat model

The caller is a shared sensor, which serves several organizations and may be compromised.

| It tries | What stops it |
|---|---|
| Write for another sensor | The row is taken from the key (R2) |
| Put text in front of an organization | No organization read returns the rows (R4, R6) |
| Put a secret into a stored check message | Values that look like secrets are masked before a report is stored, for every sensor |
| Get more jobs or secrets by claiming more | R5 |
| Fill the database | R3 |

## Data

Migration `20261231150000_shared_sensor_config_reports`: `sensor_config_reports.tenant_id` may
be NULL. `sensor_manifests.tenant_id` already could. Rolling back removes the reports of shared
sensors and resets their report digests, so that they are stored again after an upgrade.
