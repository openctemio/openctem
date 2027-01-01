-- =============================================================================
-- Migration: The severity an AI application changed, for undo
-- Description: the severity before and after, and whether an analyst's
-- override stood before and after. NULL when the change did not touch the
-- severity. An undo of a raise may need a second person's approval: its
-- severity request names the record it takes back.
-- =============================================================================
--
-- Live impact: nullable columns without a default (catalog change, no
-- rewrite). The foreign key is added NOT VALID (no scan under the lock);
-- the next migration validates it.

SET LOCAL lock_timeout = '5s';

ALTER TABLE mcp_ai_changes
    ADD COLUMN IF NOT EXISTS old_severity varchar(20),
    ADD COLUMN IF NOT EXISTS new_severity varchar(20),
    ADD COLUMN IF NOT EXISTS old_severity_override boolean,
    ADD COLUMN IF NOT EXISTS new_severity_override boolean;

ALTER TABLE finding_severity_requests
    ADD COLUMN IF NOT EXISTS undo_change_id uuid;

ALTER TABLE finding_severity_requests DROP CONSTRAINT IF EXISTS finding_severity_requests_undo_change_fk;
ALTER TABLE finding_severity_requests
    ADD CONSTRAINT finding_severity_requests_undo_change_fk FOREIGN KEY (undo_change_id)
        REFERENCES mcp_ai_changes(id) ON DELETE SET NULL NOT VALID;
