-- What a session already did at an organization's door
-- (docs/specs/organization-log-shows-who-enters.md): entered, or the code of
-- the sign-in rule that refused it. The audit log has the entry; this only
-- keeps it to one for each session. The rows go with the session.
--
-- Live impact: a new, empty table. Sessions that are open during the upgrade
-- are recorded once, at their next token refresh.
CREATE TABLE IF NOT EXISTS session_organization_marks (
    session_id uuid        NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    tenant_id  uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    outcome    varchar(64) NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_session_organization_marks PRIMARY KEY (session_id, tenant_id, outcome)
);
-- For the removal of an organization.
CREATE INDEX IF NOT EXISTS idx_session_organization_marks_tenant ON session_organization_marks (tenant_id);
CREATE POLICY session_organization_marks_tenant_isolation ON session_organization_marks
    USING (((tenant_id = (NULLIF(current_setting('app.current_tenant_id'::text, true), ''::text))::uuid)
        OR (current_setting('app.is_platform_admin'::text, true) = 'true'::text)));
COMMENT ON TABLE session_organization_marks IS
    'One row for each session, organization and outcome, so its audit entry is written once.';
