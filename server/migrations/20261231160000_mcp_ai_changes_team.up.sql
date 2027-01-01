-- =============================================================================
-- Migration: Record the team an AI application gave a finding to
-- Description: giving a finding to the team that owns its asset changes no
-- column of the finding. team_added_id names the team that the change added;
-- it is NULL when there is no team to take back.
-- =============================================================================

SET LOCAL lock_timeout = '5s';

ALTER TABLE mcp_ai_changes
    ADD COLUMN IF NOT EXISTS team_added_id uuid REFERENCES groups(id) ON DELETE SET NULL;

-- lock-ok(index): the table is new in the previous release and no row has the new column yet, so the build only reads a small table
CREATE INDEX IF NOT EXISTS idx_mcp_ai_changes_team ON mcp_ai_changes (team_added_id) WHERE team_added_id IS NOT NULL;
