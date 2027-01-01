### Security: the bundled database keeps values out of its log

- The Compose stack starts PostgreSQL with `log_error_verbosity=terse` and
  parameter logging off, so an error line no longer carries the values of a
  row or a statement. Lines now name the role, the application and the error
  code.
- New `PG_LOG_SLOW_MS` (default `-1`, off): logs statements that take at least
  that many milliseconds. `backup.sh` and the off-host backup service are left
  out.

Restart the database once to apply (`docker compose up -d`).

Docs: server/docs/deployment/docker.md
