-- The earlier version sends every target of a sensor through a pool named for it.
DROP TRIGGER IF EXISTS trg_proxy_pool_tenant ON proxy_pools;
DROP FUNCTION IF EXISTS remember_proxy_pool_tenant();
DROP TABLE IF EXISTS tenants_with_proxy_pools;
ALTER TABLE proxy_pools
    DROP COLUMN IF EXISTS carries_set_by,
    DROP COLUMN IF EXISTS carries_set_at,
    DROP COLUMN IF EXISTS carries;
