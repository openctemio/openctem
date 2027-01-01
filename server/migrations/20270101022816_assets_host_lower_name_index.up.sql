-- The liveness pass (and the address follow rules) find the host name asset
-- of an asset by lower(name); without this index every row of a pass read
-- every name of the organization.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_assets_host_lower_name ON assets (tenant_id, lower(name)) WHERE deleted_at IS NULL AND asset_type IN ('domain','subdomain');
