### Added: slow requests name their route and database time

- Each request line carries `route`, `db` (time spent in the database) and
  `db_calls`. The `slow http request` line no longer carries the path, and
  downloads and streams are not reported as slow.
- `LOG_SLOW_REQUEST_SECONDS` now defaults to `2` (was `5`).
- New `LOG_SLOW_DB_CALL_MS` (default `2000`, `0` off): a slow database call is
  logged with the function that made it, never with statement text or values.

- Docs: server/docs/development/logging.md
