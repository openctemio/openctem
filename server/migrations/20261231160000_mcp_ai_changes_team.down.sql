SET LOCAL lock_timeout = '5s';

DROP INDEX IF EXISTS idx_mcp_ai_changes_team;
ALTER TABLE mcp_ai_changes DROP COLUMN IF EXISTS team_added_id;
