### Added: choose the sensor of a private range while adding it to the scope

- Adding a private address or range to the scope asks **Which sensor reaches it?** in the same dialog. With one sensor it is
  already chosen; with several you pick, or choose later. The answer goes to the scan zones, so the first scan of the range has
  a sensor. It needs the right to manage scan zones; anyone else sees that an administrator still has to choose.
- When the entry waits for approval, the choice waits too, the approver sees it, and the last approval applies it.
- A scope entry whose private range no sensor reaches says so in the list, with **Choose sensor**. This also covers entries
  added through the API or by import.
- API: `sensor_id` on `POST /api/v1/scope/targets` and `/bulk`, `sensor` and `sensor_choice` on entries,
  `POST /api/v1/scope/targets/{id}/sensor` and `POST /api/v1/scope/targets/reach`. Without `sensor_id` nothing changes.
- One new, empty table (`scope_sensor_choices`). The API does not stop for it, and no data changes.
- Docs: server/docs/architecture/scan-zones.md
