-- Removing a record of a change sets undo_change_id to NULL; the index finds
-- those requests. Partial: a request that undoes nothing is not in it.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_finding_severity_requests_undo_change
    ON finding_severity_requests (undo_change_id) WHERE undo_change_id IS NOT NULL;
