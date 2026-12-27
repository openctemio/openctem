-- Index for the names not stored in lower case without a trailing dot
-- (docs/architecture/active-probe-gate.md): the addresses of an excluded name
-- are read for the name in any spelling. The other names are compared as they
-- are stored, through idx_assets_name_tenant_unique, so this index holds the
-- few rows left and stays small.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_assets_name_other_form
    ON assets (tenant_id)
    WHERE deleted_at IS NULL AND name <> rtrim(lower(name), '.');
