-- =============================================================================
-- Migration: Record every change an AI application makes at once to a finding
-- Description: mcp_ai_changes keeps, for one change a connected application
-- made without the person confirming it, the values needed to put it back.
-- The row is written in the transaction of the change itself.
-- =============================================================================

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS mcp_ai_changes (
    id                        uuid PRIMARY KEY DEFAULT uuid_generate_v7(),
    tenant_id                 uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id                   uuid REFERENCES users(id) ON DELETE SET NULL,
    -- The connection; no foreign key, the record outlives it.
    grant_id                  uuid NOT NULL,
    client_name               varchar(255) NOT NULL DEFAULT '',
    -- Set by the server: changes of one connection less than 30 minutes apart.
    run_id                    uuid NOT NULL,
    call_id                   uuid NOT NULL,
    finding_id                uuid,
    old_status                varchar(32) NOT NULL,
    new_status                varchar(32) NOT NULL,
    old_closure_reason        text,
    new_closure_reason        text,
    old_acceptance_expires_at timestamptz,
    new_acceptance_expires_at timestamptz,
    old_assignee_id           uuid REFERENCES users(id) ON DELETE SET NULL,
    new_assignee_id           uuid REFERENCES users(id) ON DELETE SET NULL,
    tags_added                text[] NOT NULL DEFAULT '{}',
    tags_removed              text[] NOT NULL DEFAULT '{}',
    reason                    varchar(1000) NOT NULL DEFAULT '',
    created_at                timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT mcp_ai_changes_finding_fk FOREIGN KEY (finding_id, tenant_id)
        REFERENCES findings(id, tenant_id) ON DELETE SET NULL (finding_id),
    CONSTRAINT mcp_ai_changes_once UNIQUE (tenant_id, call_id, finding_id)
);

CREATE INDEX IF NOT EXISTS idx_mcp_ai_changes_grant ON mcp_ai_changes (tenant_id, grant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mcp_ai_changes_finding ON mcp_ai_changes (finding_id, tenant_id);
CREATE INDEX IF NOT EXISTS idx_mcp_ai_changes_user ON mcp_ai_changes (user_id);
CREATE INDEX IF NOT EXISTS idx_mcp_ai_changes_old_assignee ON mcp_ai_changes (old_assignee_id) WHERE old_assignee_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_mcp_ai_changes_new_assignee ON mcp_ai_changes (new_assignee_id) WHERE new_assignee_id IS NOT NULL;

-- Policy in shadow mode, like the other tenant tables (row security stays off).
CREATE POLICY mcp_ai_changes_tenant_isolation ON mcp_ai_changes
    USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
        OR (current_setting('app.is_platform_admin', true) = 'true'));
