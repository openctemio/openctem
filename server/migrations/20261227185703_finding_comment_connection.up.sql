-- The connection of an AI application a comment was written through, so that
-- this connection, and no other, can read back what it noted. NULL for every
-- existing row and for a comment written in any other way: nobody reads those
-- back. No default, so no table rewrite. No foreign key: the id is only
-- compared, and a connection that was removed never comes back.
SET LOCAL lock_timeout = '2s';
ALTER TABLE finding_comments ADD COLUMN IF NOT EXISTS mcp_grant_id uuid;
COMMENT ON COLUMN finding_comments.mcp_grant_id IS
    'Connection of an AI application (mcp_oauth_grants.id) that wrote the content. Null after a person edits it: the text is then no longer only the application''s.';
COMMENT ON COLUMN finding_comments.is_internal IS
    'Organization-only comment: never sent to an integration, ticket or notifier outside the tenant. An AI application reads back only what the same connection wrote.';
