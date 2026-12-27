-- Work a person gives to the AI agent they connected themselves
-- (docs/specs/agent-work.md). A piece of work is a row of ai_runs
-- (executor external) with one companion row. Nobody has given any yet, so no
-- stored row changes.

ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS independent boolean NOT NULL DEFAULT false;
COMMENT ON COLUMN ai_runs.independent IS 'A second look a person asked for on purpose while another agent is on the finding.';

-- A person's connection is not an AI agent account, so work given to it names none.
ALTER TABLE ai_runs DROP CONSTRAINT IF EXISTS chk_ai_runs_ai_agent;
ALTER TABLE ai_runs ADD CONSTRAINT chk_ai_runs_ai_agent
    CHECK (ai_agent_id IS NOT NULL OR executor = 'external' OR kind ~ '\.legacy$' OR status IN ('completed', 'failed', 'canceled', 'refused')) NOT VALID;

CREATE TABLE IF NOT EXISTS ai_run_handoffs (
    run_id       uuid        NOT NULL PRIMARY KEY,
    tenant_id    uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    person_id    uuid        NULL REFERENCES users (id) ON DELETE SET NULL,
    client_ref   uuid        NULL REFERENCES mcp_oauth_clients (id) ON DELETE SET NULL,
    agent_name   varchar(255) NOT NULL,
    finding_id   uuid        NOT NULL,
    kind         varchar(16) NOT NULL,
    batch_id     uuid        NOT NULL,
    note         varchar(500) NOT NULL DEFAULT '',
    due_on       date        NULL,
    open         boolean     NOT NULL DEFAULT true,
    stop_reason  varchar(32) NULL,
    replaced_by  uuid        NULL,
    last_seen_at timestamptz NULL,
    tell_giver   boolean     NOT NULL DEFAULT false,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_ai_run_handoffs_run FOREIGN KEY (run_id, tenant_id) REFERENCES ai_runs (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT chk_ai_run_handoffs_kind CHECK (kind IN ('check', 'fix_steps')),
    CONSTRAINT chk_ai_run_handoffs_stop CHECK (stop_reason IS NULL OR (NOT open AND stop_reason IN ('by_person', 'given_to_other',
        'disconnected', 'not_allowed', 'person_left', 'no_access', 'finding_closed', 'out_of_scope', 'finding_deleted', 'no_answer')))
);
COMMENT ON TABLE ai_run_handoffs IS 'What a person gave to their own connected AI agent: one row for each ai_runs row of executor external.';
COMMENT ON COLUMN ai_run_handoffs.agent_name IS 'The name of the application when the work was given; it stays when the application is gone.';
COMMENT ON COLUMN ai_run_handoffs.finding_id IS 'Not a foreign key: work on a deleted finding is ended, not lost.';
COMMENT ON COLUMN ai_run_handoffs.open IS 'The work can still be done; changed together with ai_runs.status.';
COMMENT ON COLUMN ai_run_handoffs.replaced_by IS 'The work that took over (stop_reason given_to_other).';
COMMENT ON COLUMN ai_run_handoffs.tell_giver IS 'Its giver has not been told yet that it went to another agent.';
CREATE INDEX IF NOT EXISTS idx_ai_run_handoffs_open ON ai_run_handoffs (tenant_id, person_id, client_ref, created_at) WHERE open;
CREATE INDEX IF NOT EXISTS idx_ai_run_handoffs_finding ON ai_run_handoffs (tenant_id, finding_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_run_handoffs_client ON ai_run_handoffs (client_ref);
CREATE INDEX IF NOT EXISTS idx_ai_run_handoffs_person ON ai_run_handoffs (person_id);
CREATE INDEX IF NOT EXISTS idx_ai_run_handoffs_tell ON ai_run_handoffs (tenant_id) WHERE tell_giver;
CREATE POLICY ai_run_handoffs_tenant_isolation ON ai_run_handoffs
    USING (((tenant_id = (NULLIF(current_setting('app.current_tenant_id'::text, true), ''::text))::uuid)
        OR (current_setting('app.is_platform_admin'::text, true) = 'true'::text)));

CREATE TABLE IF NOT EXISTS mcp_connection_work (
    tenant_id         uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    person_id         uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_ref        uuid        NOT NULL REFERENCES mcp_oauth_clients (id) ON DELETE CASCADE,
    agreed_kinds      text[]      NOT NULL DEFAULT '{}',
    agreed_at         timestamptz NULL,
    declared          jsonb       NULL,
    declared_version  varchar(64) NOT NULL DEFAULT '',
    declared_at       timestamptz NULL,
    described_since   timestamptz NULL,
    described_count   integer     NOT NULL DEFAULT 0,
    last_work_call_at timestamptz NULL,
    CONSTRAINT pk_mcp_connection_work PRIMARY KEY (tenant_id, person_id, client_ref),
    CONSTRAINT chk_mcp_connection_work_kinds CHECK (agreed_kinds <@ ARRAY['check', 'fix_steps']),
    CONSTRAINT chk_mcp_connection_work_declared CHECK (declared IS NULL OR (jsonb_typeof(declared) = 'object' AND octet_length(declared::text) <= 8192))
);
COMMENT ON TABLE mcp_connection_work IS 'Which work a person agreed to give to an application they connected, and what the application says it can do. Outlives a new sign-in; ends with an explicit disconnect.';
COMMENT ON COLUMN mcp_connection_work.agreed_at IS 'When the person last decided about the kinds; NULL: never.';
COMMENT ON COLUMN mcp_connection_work.declared IS 'The application''s own words, for each kind: {"touches_target": bool, "cwe_ids": [..]}. It gives no right.';
CREATE INDEX IF NOT EXISTS idx_mcp_connection_work_client ON mcp_connection_work (client_ref);
CREATE INDEX IF NOT EXISTS idx_mcp_connection_work_person ON mcp_connection_work (person_id);
CREATE POLICY mcp_connection_work_tenant_isolation ON mcp_connection_work
    USING (((tenant_id = (NULLIF(current_setting('app.current_tenant_id'::text, true), ''::text))::uuid)
        OR (current_setting('app.is_platform_admin'::text, true) = 'true'::text)));

-- A connection is ended in several places (the person, an administrator, a
-- password change, leaving the organization, the organization's policy). The
-- work given to it ends in the same transaction, whichever it was. The lock is
-- the one giving work takes, so no work is given to a connection that is ending.
CREATE OR REPLACE FUNCTION end_agent_work_of_connection() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    why text := CASE NEW.revoked_reason WHEN 'membership' THEN 'person_left' WHEN 'policy' THEN 'not_allowed' ELSE 'disconnected' END;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('agent-work:' || NEW.tenant_id || ':' || NEW.user_id || ':' || NEW.client_ref, 0));
    IF why <> 'person_left' AND EXISTS (
        SELECT 1 FROM mcp_oauth_grants g
         WHERE g.tenant_id = NEW.tenant_id AND g.user_id = NEW.user_id AND g.client_ref = NEW.client_ref
           AND g.revoked_at IS NULL AND g.expires_at > now()) THEN
        RETURN NULL;
    END IF;
    WITH ended AS (
        UPDATE ai_run_handoffs h SET open = false, stop_reason = why
         WHERE h.tenant_id = NEW.tenant_id AND h.person_id = NEW.user_id AND h.client_ref = NEW.client_ref AND h.open
        RETURNING h.run_id, h.tenant_id)
    UPDATE ai_runs r SET status = 'canceled', error_code = why, completed_at = now(), updated_at = now()
      FROM ended WHERE r.id = ended.run_id AND r.tenant_id = ended.tenant_id;
    IF NEW.revoked_reason IN ('user', 'admin', 'membership') THEN
        DELETE FROM mcp_connection_work w
         WHERE w.tenant_id = NEW.tenant_id AND w.person_id = NEW.user_id AND w.client_ref = NEW.client_ref;
    END IF;
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION end_agent_work_of_connection() IS 'Ends the open work of a connection when its last live sign-in is revoked.';
DROP TRIGGER IF EXISTS trigger_end_agent_work_of_connection ON mcp_oauth_grants;
CREATE TRIGGER trigger_end_agent_work_of_connection
    AFTER UPDATE OF revoked_at ON mcp_oauth_grants
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION end_agent_work_of_connection();

-- Taking work: for everybody who may ask AI about a finding today. A role gets
-- nothing done with it before its person agrees on the page of a connection.
INSERT INTO permissions (id, module_id, name, description, is_active, created_at)
VALUES ('ai_work:take', 'ai_triage', 'Give work to own AI agents',
        'Let an AI agent the person connected themselves take the work they give it', true, now())
ON CONFLICT (id) DO NOTHING;
INSERT INTO role_permissions (role_id, permission_id)
SELECT role_id, 'ai_work:take' FROM role_permissions WHERE permission_id = 'ai_triage:trigger'
ON CONFLICT (role_id, permission_id) DO NOTHING;
