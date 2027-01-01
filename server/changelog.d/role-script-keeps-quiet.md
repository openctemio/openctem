### Changed: the role scripts keep their commands out of statement statistics

- `least-privilege-roles.sql` and the monitoring role script turn off `pg_stat_statements.track_utility` for their own session.
- A command of theirs that fails is not written to the server log either (`log_min_error_statement = panic` for the session).
- Docs: server/docs/deployment/database-roles.md
