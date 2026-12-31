SET LOCAL lock_timeout = '5s';

DROP INDEX IF EXISTS idx_mcp_ai_changes_undone_by;
ALTER TABLE mcp_ai_changes DROP CONSTRAINT IF EXISTS mcp_ai_changes_undone_by_fk;
ALTER TABLE mcp_ai_changes
    DROP COLUMN IF EXISTS undone_at,
    DROP COLUMN IF EXISTS undone_by;
