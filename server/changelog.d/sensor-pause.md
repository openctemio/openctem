### Added: a sensor can be paused without losing its running work

- `POST /api/v1/sensors/{id}/pause` and `/resume` (`sensors:write`, audited): a paused sensor takes no new job, the jobs it holds finish and their results are accepted. An optional end time resumes it by itself; an optional reason is shown inside the organization.
- The console's pause of a shared sensor is the same pause: running jobs finish.
- A scan whose only sensor is paused says so.
- The Sensors list shows a paused sensor as paused, with the end time and Resume; a zone held up by paused sensors says so instead of claiming it can be scanned.
- Disable, revoke and remove still stop a sensor at once.
- Upgrading adds columns only and needs no downtime. Going back to an older server: paused sensors take work again, so disable the ones that must stay quiet first.
- Docs: server/docs/architecture/sensors.md, server/docs/architecture/placement.md, server/docs/specs/sensor-pause.md
