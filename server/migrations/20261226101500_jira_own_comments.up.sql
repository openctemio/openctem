-- Comments the platform posts on tickets, so they are not copied back into
-- the timeline as somebody's words
-- (docs/architecture/ticketing-integration.md, "Our own comments").
--
-- Live impact: one new, empty table; no existing row changes.

CREATE TABLE IF NOT EXISTS jira_own_comments (
    id             uuid        NOT NULL DEFAULT uuid_generate_v7(),
    tenant_id      uuid        NOT NULL,
    integration_id uuid        NOT NULL,
    issue_key      varchar(64) NOT NULL,
    text_hash      varchar(64) NOT NULL,
    comment_id     varchar(64),
    created_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_jira_own_comments PRIMARY KEY (id),
    CONSTRAINT fk_jira_own_comments_integration_tenant FOREIGN KEY (tenant_id, integration_id)
        REFERENCES integrations (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_jira_own_comments_comment
    ON jira_own_comments (tenant_id, integration_id, comment_id) WHERE comment_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_jira_own_comments_open
    ON jira_own_comments (tenant_id, integration_id, issue_key) WHERE comment_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_jira_own_comments_open_created_at
    ON jira_own_comments (created_at) WHERE comment_id IS NULL;
COMMENT ON TABLE jira_own_comments IS
    'Comments the platform posted on tickets: a hash of the text and, once known, the id Jira gave it. Never the text.';

DROP POLICY IF EXISTS jira_own_comments_tenant_isolation ON jira_own_comments;
CREATE POLICY jira_own_comments_tenant_isolation ON jira_own_comments
    USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
        OR (current_setting('app.is_platform_admin', true) = 'true'));
