-- One row per model connection that refused (no credit, a refused key, a
-- missing model), so the administrators are told once when it begins and once
-- when it ends, and not more often than once a day. No address, key or provider
-- answer is kept. New table only.
CREATE TABLE IF NOT EXISTS ai_connection_refusals (
    connection text        NOT NULL,
    model      text        NOT NULL DEFAULT '',
    tenant_id  uuid        NULL REFERENCES tenants (id) ON DELETE CASCADE,
    reason     text        NOT NULL CHECK (reason IN ('credit', 'key', 'model')),
    since      timestamptz NOT NULL,
    last_at    timestamptz NOT NULL,
    told_at    timestamptz NULL,
    noticed_at timestamptz NULL,
    ended_at   timestamptz NULL,
    PRIMARY KEY (connection, model)
);
COMMENT ON TABLE ai_connection_refusals IS 'Model connections that refuse, or refused before.';
COMMENT ON COLUMN ai_connection_refusals.model IS 'Empty = the whole connection (credit, key); else the missing model.';
COMMENT ON COLUMN ai_connection_refusals.tenant_id IS 'NULL = the connection of the platform.';
COMMENT ON COLUMN ai_connection_refusals.told_at IS 'NULL = the administrators are not told of this refusal.';
COMMENT ON COLUMN ai_connection_refusals.noticed_at IS 'When the last refusal notice of this row was sent.';
COMMENT ON COLUMN ai_connection_refusals.ended_at IS 'NULL = refused now.';
CREATE INDEX IF NOT EXISTS idx_ai_connection_refusals_tenant ON ai_connection_refusals (tenant_id) WHERE tenant_id IS NOT NULL;
