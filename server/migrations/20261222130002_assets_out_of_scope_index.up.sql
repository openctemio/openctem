-- The out-of-scope assets of a tenant. Partial: almost every asset is in scope.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_assets_tenant_out_of_scope
    ON assets (tenant_id, id) WHERE out_of_scope_kind IS NOT NULL;
