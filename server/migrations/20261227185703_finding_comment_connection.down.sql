COMMENT ON COLUMN finding_comments.is_internal IS
    'Organization-only comment: never sent to an integration, ticket or notifier outside the tenant';
ALTER TABLE finding_comments DROP COLUMN IF EXISTS mcp_grant_id;
