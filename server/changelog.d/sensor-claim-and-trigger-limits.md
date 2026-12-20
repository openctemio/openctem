### Changed: sensor polls claim what they list; scan starts limited per member

- A sensor's poll of `GET /api/v2/sensor/commands` now always claims the
  commands it returns, up to the sensor's free slots, with or without the
  `capacity` feature; a claim by id takes a scan only into a free slot.
  Sensors on sdk-go v0.18.0 or later already claim this way and need no
  change.
- Scan triggers, quick scans and previews, emergency runs, asset scans and
  discovery runs are rate limited per member and per organization, counted in
  the shared rate-limit store, on every install.
- Docs: server/docs/architecture/job-dispatch.md
