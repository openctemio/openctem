-- Where the person of a connection confirms its changes: on our page, inside
-- the connected application, or not at all (docs/specs/ai-acts.md). Every
-- connection has "page", which is how changes are confirmed today; nothing
-- sets another value yet. change_mode_version counts changes of the choice, so
-- that what was agreed under an earlier one is not used under a later one.
--
-- Live impact: two columns with a constant default, so no row is rewritten;
-- the constraint is validated without blocking reads or writes.
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS change_mode text NOT NULL DEFAULT 'page';
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS change_mode_version integer NOT NULL DEFAULT 0;
ALTER TABLE mcp_oauth_grants DROP CONSTRAINT IF EXISTS mcp_oauth_grants_change_mode_check;
ALTER TABLE mcp_oauth_grants ADD CONSTRAINT mcp_oauth_grants_change_mode_check
    CHECK (change_mode IN ('page', 'app', 'none')) NOT VALID;
ALTER TABLE mcp_oauth_grants VALIDATE CONSTRAINT mcp_oauth_grants_change_mode_check;
COMMENT ON COLUMN mcp_oauth_grants.change_mode IS
    'Where the person confirms the changes of this connection: page (our page), app (inside the application), none (not asked).';
COMMENT ON COLUMN mcp_oauth_grants.change_mode_version IS
    'Counts changes of change_mode.';
