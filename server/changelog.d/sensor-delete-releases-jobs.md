### Fixed: deleting a sensor releases its jobs at once

- Jobs held by a deleted sensor waited for their lease to run out. Deleting a
  sensor now releases them in the same request, as revoking does: scan work is
  queued again for another sensor, work addressed to that sensor fails.

Docs: server/docs/architecture/sensors.md
