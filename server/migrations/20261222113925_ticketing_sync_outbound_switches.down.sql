-- The earlier version reads ticketing.sync_enabled, which was not changed.
-- Rows stay: they may hold finding_follows_ticket.
ALTER TABLE ticketing_sync_settings
    DROP COLUMN IF EXISTS check_result_comments,
    DROP COLUMN IF EXISTS ticket_follows_unmapped,
    DROP COLUMN IF EXISTS ticket_follows_finding;
