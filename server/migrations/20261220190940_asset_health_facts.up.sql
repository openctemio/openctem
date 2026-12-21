-- Inventory health facts (docs/architecture/inventory-health.md).
--
-- asset_health_facts: one row per asset that misses a field its type
-- recommends or a link its type expects (sparse: a complete asset has no
-- row). Written only by the health reconciler, which recomputes a tenant in
-- batches; read by the asset list's `health` filter as its candidate set and
-- by the Needs attention figures. Holds names of registry fields and links,
-- never asset data.
--
-- asset_health_runs: per tenant, when the last full refresh finished, and
-- the cursor of a refresh still in progress (a large tenant is refreshed
-- over several ticks).
--
-- Live impact: two new empty tables; nothing on existing tables is locked or
-- rewritten. The reconciler fills them after deploy.

CREATE TABLE asset_health_facts (
    tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    asset_id       uuid NOT NULL,
    missing_fields text[] NOT NULL DEFAULT ARRAY[]::text[],
    missing_links  text[] NOT NULL DEFAULT ARRAY[]::text[],
    computed_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, asset_id),
    CONSTRAINT fk_asset_health_facts_tenant_asset FOREIGN KEY (tenant_id, asset_id)
        REFERENCES assets(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_asset_health_facts_not_empty CHECK (cardinality(missing_fields) > 0 OR cardinality(missing_links) > 0)
);

COMMENT ON TABLE asset_health_facts IS
    'Inventory health: assets missing a recommended field or an expected link (sparse), refreshed by the health reconciler.';

CREATE TABLE asset_health_runs (
    tenant_id    uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    refreshed_at timestamptz,
    cursor_id    uuid,
    started_at   timestamptz,
    assets_seen  integer NOT NULL DEFAULT 0,
    duration_ms  integer NOT NULL DEFAULT 0
);

COMMENT ON TABLE asset_health_runs IS
    'Inventory health: when the reconciler last refreshed a tenant''s facts.';
