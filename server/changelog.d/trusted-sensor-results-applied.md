### Behaviour change: results from your own trusted sensors are applied by default

- A sensor report that names no command (a host CLI run, the sensor's own
  schedule, a tool built on the SDK) from one of the organization's own
  **trusted** sensors is now applied with the unsolicited limits (existing
  assets and findings a person resolved are left alone), audited and counted,
  in organizations that never saved a result policy. Before, it waited in the
  results quarantine for a person.
- New sensors, shared sensors and sensors of another organization keep the
  quarantine; collectors and CI runners push as before. A saved policy
  (`warn` or `quarantine`) applies exactly as saved. The output-type binding
  of command-bound reports is unchanged.
- `GET /api/v1/sensors/result-policy` adds `default_trusted_mode` (`warn`)
  next to `default_mode` (`quarantine`, for sensors that are not trusted).
- **Upgrade note:** no migration. Organizations created since the result
  policy existed and that never saved it apply their trusted sensors'
  reports from now on. To hold every unsolicited report for review again:
  `PUT /api/v1/sensors/result-policy` with `{"mode":"quarantine"}`
  ("Quarantine every unsolicited result").
- Docs: server/docs/architecture/sensor-result-binding.md
