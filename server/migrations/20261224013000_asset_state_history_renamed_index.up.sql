-- Index for the former names of assets (docs/architecture/active-probe-gate.md):
-- an exclusion also counts for an asset that had the excluded name. Renames are
-- a small part of the history, so the index stays small.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_asset_state_history_renamed
    ON asset_state_history (tenant_id, asset_id)
    WHERE change_type = 'renamed';
