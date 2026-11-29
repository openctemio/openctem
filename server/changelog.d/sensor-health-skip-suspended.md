### Fixed: the sensor-health controller skips a suspended organization's sensors

- A suspended organization's sensors are refused at authentication, so they stop sending heartbeats. The
  sensor-health controller still moved them to late, stale and offline and wrote `sensor.disconnected` entries
  into the suspended organization's log. It now skips them, as the organization's other scheduled work is
  skipped, and watches them again once the suspension is lifted. Shared sensors are always watched.
- Docs: server/docs/architecture/organization-suspension.md (Scheduled work)
