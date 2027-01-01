-- The newest announced deadline breach of an organization, read by each pass of
-- the overdue notices: per organization and once more where somebody is due.
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement. The migration runner
-- drops an index of this name that an interrupted build left unfinished.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_sla_breach_notified
    ON findings (tenant_id, sla_breach_notified_at DESC)
    WHERE sla_breach_notified_at IS NOT NULL;
