### Fixed: shared sensors hear about waiting shared jobs on their heartbeat

- A shared sensor's heartbeat never reported waiting work, so an idle shared fleet took a new shared job only on its 5-minute safety poll. The heartbeat now carries `pending_jobs` for a shared sensor too: the count (at most 10) of shared jobs its next poll would offer, from the shared poll's own query. Only the count is sent; no organization or job is named.
- Docs: server/docs/architecture/sensors.md
