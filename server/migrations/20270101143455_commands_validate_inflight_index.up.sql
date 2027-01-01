-- The reachability checks of one organization still running, counted before
-- each re-check of a fix report (per-organization and per-asset limits).
--
-- Live impact: built CONCURRENTLY (no write lock on commands); the only
-- statement in this file because CONCURRENTLY cannot run inside a transaction.
-- The index holds only validate commands in flight, so it stays small. No data
-- changes.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_commands_validate_inflight
    ON commands (tenant_id, created_at)
    WHERE type = 'validate' AND status IN ('pending', 'acknowledged', 'running');
