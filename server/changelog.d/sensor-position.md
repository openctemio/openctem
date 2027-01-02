### Added: a finding says whether it was scanned from inside the network or from the internet

- Approving a new sensor asks where it stands: inside the network (chosen already) or on the internet. Each source of a finding then says from where it scanned, and the findings list can be filtered by what was seen from the internet. Migrations `20270101074910` to `20270101074912`.
- Sensors you already have are "Not known" until someone says it: open the sensor and choose "Set where it stands". Platform administrators do the same for shared sensors in the console. Nothing is guessed, and not known never counts as seen from the internet. What a sensor reported before keeps its label, and every change is in the audit log.
- Scripts: `PUT /api/v1/sensors/{id}/position`, `position` when approving a sensor, `scanned_from` in `GET /api/v1/findings/{id}/sightings`, the filter `seen_from_outside`, and `bootstrap-admin sensor-token -position`.
- Docs: server/docs/architecture/sensors.md (Where a sensor stands)
