-- The scheduler takes the oldest due scan of each organization in turn.
-- CONCURRENTLY: no write lock on a live table.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_scans_due_per_tenant
    ON scans (tenant_id, next_run_at)
    WHERE status = 'active' AND next_run_at IS NOT NULL;
