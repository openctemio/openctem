-- What a person has to check. Partial: a finding nobody checks is not in it, so
-- it costs nothing until somebody takes one.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_tenant_reviewer
    ON findings (tenant_id, reviewer_id) WHERE reviewer_id IS NOT NULL;
