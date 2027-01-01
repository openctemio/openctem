SET LOCAL lock_timeout = '5s';

ALTER TABLE mcp_ai_changes VALIDATE CONSTRAINT mcp_ai_changes_undone_by_fk;
