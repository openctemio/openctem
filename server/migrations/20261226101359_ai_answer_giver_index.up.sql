-- The answers of a person: read when the account is deleted or erased.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_ai_triage_results_giver
    ON ai_triage_results (giver_id) WHERE giver_id IS NOT NULL;
