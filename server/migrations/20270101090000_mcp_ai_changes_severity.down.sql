SET LOCAL lock_timeout = '5s';

ALTER TABLE finding_severity_requests DROP CONSTRAINT IF EXISTS finding_severity_requests_undo_change_fk;
ALTER TABLE finding_severity_requests DROP COLUMN IF EXISTS undo_change_id;
ALTER TABLE mcp_ai_changes
    DROP COLUMN IF EXISTS old_severity,
    DROP COLUMN IF EXISTS new_severity,
    DROP COLUMN IF EXISTS old_severity_override,
    DROP COLUMN IF EXISTS new_severity_override;
