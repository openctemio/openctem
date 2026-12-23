-- The hidden exposures of a tenant. Partial: almost every row is in scope.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_exposure_events_tenant_out_of_scope
    ON exposure_events (tenant_id, asset_id) WHERE asset_out_of_scope;
