ALTER TABLE mcp_oauth_grants DROP COLUMN IF EXISTS second_factor, DROP COLUMN IF EXISTS approved_at;
ALTER TABLE mcp_oauth_requests DROP COLUMN IF EXISTS second_factor, DROP COLUMN IF EXISTS approved_at;
ALTER TABLE users DROP COLUMN IF EXISTS credentials_changed_at;
