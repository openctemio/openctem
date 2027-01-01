-- Removing a user sets undone_by to NULL; the index finds those records.
-- Partial: a change nobody took back is not in it.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_mcp_ai_changes_undone_by
    ON mcp_ai_changes (undone_by) WHERE undone_by IS NOT NULL;
