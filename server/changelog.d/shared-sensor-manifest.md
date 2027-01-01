### Fixed: a shared sensor can register its manifest and config report

- `PUT` and `GET /api/v2/sensor/manifest` and `PUT /api/v2/sensor/config-report` answered a shared sensor `403 scope-denied`, so it kept sending both and the platform kept neither. They are now stored for that sensor, under the same size limits as an organization's sensor. No organization sees them, and registering changes neither the jobs the sensor can claim nor what it is given.
- Values that look like secrets in the text of a config report check are masked before the report is stored.
- Migration `20261231150000`: `sensor_config_reports.tenant_id` may be NULL.
- Docs: server/docs/specs/shared-sensor-manifest.md
