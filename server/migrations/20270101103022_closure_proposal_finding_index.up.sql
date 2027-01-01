-- The proposals of one finding in every state: the finding page counts how
-- often the finding came back after it looked clean.
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement. The migration runner
-- drops an index of this name that an interrupted build left unfinished.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_finding_closure_proposals_finding
    ON finding_closure_proposals (tenant_id, finding_id);
