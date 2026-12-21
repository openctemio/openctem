### Added: "Was this us?" and a run's Run log in the console

- **Scans, Was this us?**: enter a host or an IP address and a time span to see which scan task sent the traffic, or left from that address. The answer is yes, no or not recorded; it is never "no" while a task that ran in that time has no full run log. Times are in the reader's time zone, named with its UTC offset.
- **Run log** tab on a scan run: what each task sent to each host and when, the address it left from and the checks it ran.
- API: `GET /api/v1/scan-runs/lookup` also returns `answer`, `from`, `to`, `tasks`, `unrecorded_tasks`, `unknown_source_tasks` and `limited`; `GET /api/v1/scan-runs/{id}/log` returns `unrecorded_tasks`.
- Migrations `scan_run_logs_addrs_partial` (one column with a constant default) and `commands_run_log_coverage_index` (one partial index on `commands`, built concurrently): no write lock, no backfill, the API does not need to stop.
- Docs: server/docs/architecture/scan-run-log.md
