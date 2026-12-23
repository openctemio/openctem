-- The rows of finding_status_approvals an AI agent or an API key wrote, for the agent filter and
-- the foreign key to via_labels.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_finding_status_approvals_via
    ON finding_status_approvals (via_id)
    WHERE via_id IS NOT NULL;
