-- "Was this us?" (docs/architecture/scan-run-log.md) counts the tasks that
-- ran in a time window without a full run log, so an empty answer is never
-- shown as "no" when nothing was recorded. It reads one organization's tasks
-- that can contact targets, by when they ended (a task still running has not
-- ended). CONCURRENTLY: no write lock on a live table.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_commands_run_log_coverage
    ON commands (tenant_id, COALESCE(completed_at, 'infinity'::timestamptz))
    WHERE type IN ('scan', 'validate', 'retest', 'connector_scan') AND acknowledged_at IS NOT NULL;
