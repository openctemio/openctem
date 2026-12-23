-- The hidden rows of a tenant: the "N out of scope" count and the reconciler's
-- way back. Partial: almost every row is in scope. CONCURRENTLY: no write lock.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_tenant_out_of_scope
    ON findings (tenant_id, asset_id) WHERE asset_out_of_scope;
