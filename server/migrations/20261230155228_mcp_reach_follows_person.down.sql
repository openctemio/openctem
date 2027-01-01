ALTER TABLE mcp_oauth_grants
    DROP COLUMN IF EXISTS reach_wide_seen,
    DROP COLUMN IF EXISTS reach_follows_person;
ALTER TABLE mcp_oauth_requests DROP COLUMN IF EXISTS reach_follows_person;
