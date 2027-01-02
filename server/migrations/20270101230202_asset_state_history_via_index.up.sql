-- The rows of asset_state_history an AI agent or an API key wrote, for the
-- foreign key to via_labels.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_asset_state_history_via
    ON asset_state_history (via_id)
    WHERE via_id IS NOT NULL;
