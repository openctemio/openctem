-- The rows of remediation_task_events an AI agent or an API key wrote, for the agent filter and
-- the foreign key to via_labels.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_remediation_task_events_via
    ON remediation_task_events (via_id)
    WHERE via_id IS NOT NULL;
