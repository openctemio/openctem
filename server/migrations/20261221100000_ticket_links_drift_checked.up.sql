-- When the daily check last confirmed that a link's tracker issue still
-- exists (docs/architecture/ticketing-integration.md, "Deleted issues"). NULL: never
-- checked, so it is checked first.
--
-- Live impact: ADD COLUMN without a default only changes the catalog (no table
-- rewrite, a brief lock). No data changes.
ALTER TABLE ticket_links ADD COLUMN IF NOT EXISTS drift_checked_at timestamptz;

COMMENT ON COLUMN ticket_links.drift_checked_at IS
    'When the daily check last confirmed the tracker issue exists; NULL = never checked.';
