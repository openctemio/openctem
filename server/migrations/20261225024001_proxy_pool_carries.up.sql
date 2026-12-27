-- Where a proxy pool leads, as a person said it, and which organizations have
-- ever had a pool (docs/specs/proxy-pool-destination.md).
--
-- carries: public (out to the internet) or all (also into the organization's
-- own network). carries_set_at NULL: nobody has answered yet.
--
-- Live impact: proxy_pools holds at most 20 rows for each organization, so the
-- added columns, the check and the update take milliseconds. Data: a pool that
-- is named for a sensor now keeps carrying every target; nobody is recorded as
-- having answered. The new table is filled from the pools, the recorded job
-- paths and the audit log (by its index on action).
ALTER TABLE proxy_pools
    ADD COLUMN carries text NOT NULL DEFAULT 'public'
        CONSTRAINT chk_proxy_pools_carries CHECK (carries IN ('public', 'all')),
    ADD COLUMN carries_set_at timestamptz,
    ADD COLUMN carries_set_by uuid REFERENCES users (id) ON DELETE SET NULL;

COMMENT ON COLUMN proxy_pools.carries IS
    'Which targets the pool carries for a sensor it is named for: public, or all (also internal ones).';
COMMENT ON COLUMN proxy_pools.carries_set_at IS
    'When a person said where the pool leads; NULL: nobody has answered.';

-- lock-ok(dml): at most 20 pools for each organization, one statement by key.
UPDATE proxy_pools p SET carries = 'all'
 WHERE EXISTS (SELECT 1 FROM proxy_sensor_assignments a
                WHERE a.tenant_id = p.tenant_id AND a.pool_id = p.id);

CREATE TABLE tenants_with_proxy_pools (
    tenant_id     uuid PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    first_seen_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE tenants_with_proxy_pools IS
    'Organizations that have or had a proxy pool. Written by trg_proxy_pool_tenant and kept when the pool is deleted.';

CREATE FUNCTION remember_proxy_pool_tenant() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO tenants_with_proxy_pools (tenant_id) VALUES (NEW.tenant_id)
    ON CONFLICT (tenant_id) DO NOTHING;
    RETURN NULL;
END;
$$;

-- The trigger comes before the fill, so a pool created meanwhile is not missed.
CREATE TRIGGER trg_proxy_pool_tenant
    AFTER INSERT OR UPDATE OF tenant_id ON proxy_pools
    FOR EACH ROW EXECUTE FUNCTION remember_proxy_pool_tenant();

INSERT INTO tenants_with_proxy_pools (tenant_id, first_seen_at)
SELECT s.tenant_id, min(s.at)
  FROM (SELECT tenant_id, created_at AS at FROM proxy_pools
        UNION ALL
        SELECT tenant_id, assigned_at FROM proxy_command_egress
        UNION ALL
        SELECT tenant_id, logged_at FROM audit_logs
         WHERE action IN ('proxy_pool.created', 'proxy_pool.updated', 'proxy_pool.deleted',
                          'proxy_pool.endpoints_changed', 'proxy_pool.credentials_changed',
                          'proxy_pool.endpoint_updated', 'proxy_pool.endpoint_quarantined',
                          'proxy_pool.test_requested', 'proxy_pool.tested')) s
  JOIN tenants t ON t.id = s.tenant_id
 GROUP BY s.tenant_id
ON CONFLICT (tenant_id) DO NOTHING;
