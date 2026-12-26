-- When a person's sign-in credentials last changed, and when each connected
-- application was approved. A connection approved before the change stops
-- working on its next request, whether or not the clean-up after the change
-- ran. docs/architecture/mcp-authorization.md.
--
-- Live impact: five nullable or constant-default columns, no table rewrite and
-- no backfill. NULL credentials_changed_at: no change since this migration.
-- NULL approved_at: approved before it; created_at stands in.
ALTER TABLE users ADD COLUMN IF NOT EXISTS credentials_changed_at timestamptz;
COMMENT ON COLUMN users.credentials_changed_at IS
    'Last change of the password or second factor, or sign-out everywhere. Connected applications approved before it are refused.';

-- second_factor: what the approving session proved. proven: a second factor;
-- provider: the organization''s own identity provider, without proof; none;
-- empty: approved before this was recorded.
ALTER TABLE mcp_oauth_requests
    ADD COLUMN IF NOT EXISTS approved_at timestamptz,
    ADD COLUMN IF NOT EXISTS second_factor varchar(16) NOT NULL DEFAULT '';
ALTER TABLE mcp_oauth_grants
    ADD COLUMN IF NOT EXISTS approved_at timestamptz,
    ADD COLUMN IF NOT EXISTS second_factor varchar(16) NOT NULL DEFAULT '';
