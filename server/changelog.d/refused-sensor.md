### Fixed: a sensor whose work the platform refuses is no longer shown as online

- A sensor whose identity was refused on protocol v3 sends only its heartbeat. It was shown as
  online and could be chosen for jobs it never fetched. It now takes no work, is
  not counted as online anywhere, and the console says "The platform refuses this sensor's work.
  Update the sensor." It is online again with its first heartbeat that no longer reports it.
- When such a sensor falls silent it goes offline, with the usual notification. A silent sensor that
  stood in the health `error` before the upgrade goes offline once too, with that notification.
- The feed relay alert no longer counts a refused relay sensor as online.
- A shared sensor that uses protocol v2 by design is healthy; the console says so.
- The sensor's activity shows the change once in each direction, not at every heartbeat.
- API additions: `work_refused` on a sensor, the health reason `work_refused` and the activity type
  `work_refused`. `state` keeps its values: such a sensor is `stale`, so a client of an earlier
  release keeps working.
- Docs: server/docs/architecture/sensors.md
