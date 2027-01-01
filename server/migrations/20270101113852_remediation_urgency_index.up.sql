-- The remediation list reads one organization's tasks in urgency order.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_remediation_tasks_urgency
    ON remediation_tasks (tenant_id, state, top_priority, exploited DESC, deadline);
