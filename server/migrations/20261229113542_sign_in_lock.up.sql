-- Stopping an organization's sign-in connection in an emergency
-- (docs/specs/organization-sign-in-emergency-off.md).
--
-- tenant_sso_locks: one row per organization whose sign-in connections are
-- locked by a platform administrator. While the row exists nobody can add,
-- change or turn on a connection. locked_by is a platform administrator, kept
-- without a foreign key so removing the administrator keeps the lock.
-- connections_on names the connections that stayed on when it was locked, so
-- one that is turned on later (only an older API instance does that) is told apart.
--
-- sessions.idp_connection_id: the connection (tenant_identity_providers or
-- saml_providers) that started a session, so stopping one connection ends its
-- own sessions. No foreign key: a removed connection must not touch sessions.
--
-- Live impact: a new, empty table and one nullable column without a default;
-- no rewrite and no scan. The API does not need to stop.
SET LOCAL lock_timeout = '2s';

CREATE TABLE tenant_sso_locks (
    tenant_id uuid        NOT NULL,
    reason    text        NOT NULL,
    locked_by uuid        NOT NULL,
    locked_at timestamptz NOT NULL DEFAULT now(),
    connections_on uuid[] NOT NULL DEFAULT '{}',
    CONSTRAINT pk_tenant_sso_locks PRIMARY KEY (tenant_id),
    CONSTRAINT fk_tenant_sso_locks_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT chk_tenant_sso_locks_reason CHECK (char_length(reason) BETWEEN 1 AND 500)
);
COMMENT ON TABLE tenant_sso_locks IS
    'Organizations whose sign-in connections a platform administrator locked. While a row exists no connection can be added, changed or turned on.';

CREATE POLICY tenant_sso_locks_tenant_isolation ON tenant_sso_locks
    USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
        OR (current_setting('app.is_platform_admin', true) = 'true'));

ALTER TABLE sessions ADD COLUMN idp_connection_id uuid;
COMMENT ON COLUMN sessions.idp_connection_id IS
    'Sign-in connection of the organization in idp_tenant_id that started this session. NULL for other sessions and for those started before it was recorded.';
