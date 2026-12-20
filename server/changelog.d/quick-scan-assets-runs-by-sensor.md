### Added: quick scans of assets by id, and runs by sensor

- `POST /scans/quick` takes `asset_ids` (named by the server, refused as a whole when one is outside the caller's scope, another organization's or unknown) and `sensor_preference`, `scan_zone_id` and `profile_id`, each checked against the organization before anything is stored. `targets` is no longer required when asset ids are given.
- `GET /scan-runs?sensor_id=<id>` (and `sensor_id_not`) lists the runs a sensor took a task of, inside the caller's organization.
- Docs: server/docs/architecture/scan-targets.md, server/docs/architecture/list-query-contract.md
