-- Since when what a connector syncs waits before it may enter the scope: set
-- when a member without access to all assets created the connector or changed
-- its address, credentials or filters, cleared when somebody with that access
-- confirms it (docs/architecture/tenable-sc-connector.md, "Synced assets are
-- in scope"). Existing connectors are not held.
--
-- Live impact: ADD COLUMN without a default only changes the catalog (no table
-- rewrite, a brief lock). No data changes.
ALTER TABLE integrations ADD COLUMN IF NOT EXISTS scope_held_at timestamptz;

COMMENT ON COLUMN integrations.scope_held_at IS
    'Since when the connector adds nothing to the scope until somebody with access to all assets confirms it; NULL = it may.';
