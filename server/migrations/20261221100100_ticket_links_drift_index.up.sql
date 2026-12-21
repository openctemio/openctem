-- The daily check reads active links, never-checked first, then the oldest
-- check. Partial on state = 'active': unlinked and deleted links are never
-- read. CONCURRENTLY: no write lock on a live table.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ticket_links_drift_check
    ON ticket_links (drift_checked_at NULLS FIRST, id) WHERE state = 'active';
