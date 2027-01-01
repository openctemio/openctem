-- Checks the rows that already exist against mcp_oauth_grants_change_mode_check
-- (added NOT VALID by mcp_grant_change_mode). In its own file so that the check
-- runs without the lock of the statement that added the constraint.
--
-- Live impact: one row per connection, read while reads and writes continue.
ALTER TABLE mcp_oauth_grants VALIDATE CONSTRAINT mcp_oauth_grants_change_mode_check;
