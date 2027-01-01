-- One row while a model connection is refused (no credit, a refused key, a
-- missing model), so the administrators are told once when it begins and once
-- when it ends. No address, key or provider answer is kept. New table only.
CREATE TABLE IF NOT EXISTS ai_connection_refusals (
    connection text        PRIMARY KEY,
    tenant_id  uuid        NULL REFERENCES tenants (id) ON DELETE CASCADE,
    reason     text        NOT NULL CHECK (reason IN ('credit', 'key', 'model')),
    since      timestamptz NOT NULL,
    last_at    timestamptz NOT NULL,
    told_at    timestamptz NULL
);
COMMENT ON TABLE ai_connection_refusals IS 'Model connections that are refused now.';
COMMENT ON COLUMN ai_connection_refusals.tenant_id IS 'NULL = the connection of the platform.';
COMMENT ON COLUMN ai_connection_refusals.told_at IS 'NULL = the administrators are not told yet.';
CREATE INDEX IF NOT EXISTS idx_ai_connection_refusals_tenant ON ai_connection_refusals (tenant_id) WHERE tenant_id IS NOT NULL;
