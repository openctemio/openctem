### Added: inventory health facts, list filter and figures

- A new reconciler (`asset-health`) stores, per asset, the recommended fields it misses and
  the expected links it lacks (`asset_health_facts`, migration `20261220190940`), refreshing
  each organization at most every 15 minutes in batches.
- `GET /assets?health=missing_details|missing_link` lists those assets inside the caller's
  data scope; a fixed asset leaves the list at once.
- `GET /assets/attention/summary` adds `missing_details`, `missing_link` and
  `not_seen_lately` (stale assets), each its list's total for the reader.
- Upgrade: additive migration (two new tables), no API stop, no data change.
- Docs: server/docs/architecture/inventory-health.md
