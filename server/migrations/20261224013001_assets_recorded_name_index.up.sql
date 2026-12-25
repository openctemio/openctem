-- Index for the assets that record a host name other than their own name
-- (docs/architecture/active-probe-gate.md): an exclusion of that name also
-- counts for them. Assets whose recorded host name is their name are left out.
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_assets_recorded_name
    ON assets (tenant_id)
    WHERE deleted_at IS NULL
      AND (rtrim(lower(properties->>'hostname'), '.') <> rtrim(lower(name), '.')
           OR rtrim(lower(properties->>'fqdn'), '.') <> rtrim(lower(name), '.'));
