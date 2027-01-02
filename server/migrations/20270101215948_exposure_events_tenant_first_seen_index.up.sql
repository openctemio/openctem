-- The Changes page reads an organization's newest exposures first.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_exposure_events_tenant_first_seen
    ON exposure_events (tenant_id, first_seen_at DESC, id);
