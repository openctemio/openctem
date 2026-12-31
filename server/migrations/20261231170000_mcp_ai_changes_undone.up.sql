-- =============================================================================
-- Migration: When a change an AI application made was taken back, and by whom
-- Description: the record stays; undo only marks it.
-- =============================================================================

SET LOCAL lock_timeout = '5s';

ALTER TABLE mcp_ai_changes
    ADD COLUMN IF NOT EXISTS undone_at timestamptz,
    ADD COLUMN IF NOT EXISTS undone_by uuid;

ALTER TABLE mcp_ai_changes DROP CONSTRAINT IF EXISTS mcp_ai_changes_undone_by_fk;
ALTER TABLE mcp_ai_changes
    ADD CONSTRAINT mcp_ai_changes_undone_by_fk FOREIGN KEY (undone_by)
        REFERENCES users(id) ON DELETE SET NULL NOT VALID;

CREATE INDEX IF NOT EXISTS idx_mcp_ai_changes_undone_by ON mcp_ai_changes (undone_by) WHERE undone_by IS NOT NULL;
