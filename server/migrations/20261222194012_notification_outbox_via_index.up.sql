-- The rows of notification_outbox an AI agent or an API key wrote, for the agent filter and
-- the foreign key to via_labels.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_notification_outbox_via
    ON notification_outbox (via_id)
    WHERE via_id IS NOT NULL;
