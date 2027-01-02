### Changed: the Sensors page says what needs you

- The list shows four states (Working, Needs attention, Offline, Paused) with at most one reason each, in that order of urgency, under one sentence that says whether your scan zones can be scanned. The summary tiles, the state legend and the clean-up hint are gone; their facts are in the sentence and in the Status filter.
- The list has six columns: Sensor, Zone, Status, Version, Jobs and the row menu. Host, tools, local policy and the other columns are still there under "Columns". Refresh, content refresh, CSV export and grouping are in the "..." menu beside the filters.
- `GET /api/v1/sensors` and the assistant tool `list_sensors` return `display_state` and `top_reason`; the tool also returns each sensor's health messages and zones.
- The sentence about zones counts only sensors that can scan now. `GET /api/v1/sensors` returns `can_scan` for each sensor: false when it takes no jobs, its host refuses, or its access allows no active scan (a sensor still at trust level New, for example).
- Upgrade note: nothing has to be done. The exact state stays in the API and as a filter.
- Docs: server/docs/specs/sensors-page.md, web/docs/ui/visual-style.md.
