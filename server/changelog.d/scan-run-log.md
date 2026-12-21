### Added: scan run log, per task and host, and a "was this us?" lookup

- A completed scan task's result may carry `run_log`: what it sent to each host (requests, connections, first and last request, response classes) and which checks it ran. The platform stores it once per task, bounded and cleaned, in two new tables (migration `scan_run_log`; new empty tables, no backfill, the API does not need to stop).
- The address the traffic left from is decided by the platform: the address it saw the sensor at for direct traffic, the verified exit addresses of the proxy endpoints it handed the task for proxied traffic; a platform sensor's address is never kept per organization.
- `GET /api/v1/scan-runs/{id}/run-log` reads a run's run log; `GET /api/v1/scan-runs/lookup?q=&from=&to=` finds the tasks that sent requests to a host or an address, or whose traffic left from an address, in a window of at most 90 days. Both need `scans:read`.
- Docs: server/docs/architecture/scan-run-log.md
