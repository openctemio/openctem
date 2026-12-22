-- The audit entries an AI agent or an API key made, by its label, for the
-- agent filter of the audit log (docs/architecture/via-label.md).
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_audit_logs_via_label
    ON audit_logs (tenant_id, (metadata->'via_label'->>'id'))
    WHERE metadata ? 'via_label';
