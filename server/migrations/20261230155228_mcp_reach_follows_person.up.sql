-- A connection of an AI application reads what its person may read, decided at
-- every request. reach_follows_person says so; it starts false, so a
-- connection made before (or by a server that does not know the column) stays
-- on the data given to the person directly. full_data is never set for a new
-- connection, so an older server reads a new one as the narrower kind.
-- reach_wide_seen remembers that the reach was wide at the last refresh, so a
-- role lost since is audited once.
ALTER TABLE mcp_oauth_requests
    ADD COLUMN IF NOT EXISTS reach_follows_person BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE mcp_oauth_grants
    ADD COLUMN IF NOT EXISTS reach_follows_person BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS reach_wide_seen BOOLEAN NOT NULL DEFAULT FALSE;
-- lock-ok(dml): only active AI connections with full data, a handful of rows per installation
UPDATE mcp_oauth_grants SET reach_wide_seen = TRUE WHERE full_data AND revoked_at IS NULL;
