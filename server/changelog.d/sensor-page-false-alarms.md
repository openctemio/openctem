### Fixed: a sensor that runs all its jobs no longer looks like it needs attention

- A sensor with no local policy on its host, and not required to have one, is
  the normal install: it follows the platform's signed scope. It is no longer
  counted as unhardened (`policy_none`), and the console shows it in plain
  text, not as a warning. `policy_none` now means a sensor too old to read a
  local policy. Nothing changes in which jobs a sensor may run.
- In the sensor readiness checklist, steps needed only to scan internal
  networks are shown quietly, after the others, while no zone of the sensor
  asks for that (`optional` on `GET /api/v1/sensors/{id}/readiness`). An open
  step reads "Not done yet".
- Docs: server/docs/architecture/sensors.md, server/docs/architecture/sensor-readiness.md, server/docs/operations/monitoring.md
