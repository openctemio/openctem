-- An organization sets up sign-in with its own provider
-- (docs/specs/organization-sign-in-own-provider.md).
--
-- tenant_sso_drafts: a prepared setup that is not on, at most one per
-- organization and provider. Nothing signs in with it. revision moves on with
-- every edit, send-back and emergency stop, and a passed test belongs to one
-- revision. client_secret_encrypted is sealed like the connection's.
--
-- tenant_identity_providers.set_up_by_organization_at: when an owner of the
-- organization turned this connection on from its own setup. NULL for a
-- connection a platform administrator set up.
--
-- Live impact: a new, empty table and one nullable column without a default; no
-- rewrite. The API does not need to stop. No data changes.
SET LOCAL lock_timeout = '2s';

CREATE TABLE tenant_sso_drafts (
    id                       uuid        NOT NULL DEFAULT uuid_generate_v7(),
    tenant_id                uuid        NOT NULL,
    provider                 text        NOT NULL,
    client_id                text        NOT NULL,
    client_secret_encrypted  text        NOT NULL,
    directory_id             text,
    client_secret_expires_on date,
    revision                 integer     NOT NULL DEFAULT 1,
    prepared_by              uuid,
    prepared_at              timestamptz NOT NULL DEFAULT now(),
    tested_revision          integer,
    tested_by                uuid,
    tested_account           text,
    tested_workspace_domain  text,
    tested_at                timestamptz,
    sent_back_by             uuid,
    sent_back_at             timestamptz,
    notified_revision        integer,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_tenant_sso_drafts PRIMARY KEY (id),
    CONSTRAINT uq_tenant_sso_drafts_provider UNIQUE (tenant_id, provider),
    CONSTRAINT fk_tenant_sso_drafts_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT fk_tenant_sso_drafts_prepared_by FOREIGN KEY (prepared_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT fk_tenant_sso_drafts_tested_by FOREIGN KEY (tested_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT fk_tenant_sso_drafts_sent_back_by FOREIGN KEY (sent_back_by) REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT chk_tenant_sso_drafts_provider CHECK (provider IN ('entra_id', 'google_workspace')),
    CONSTRAINT chk_tenant_sso_drafts_directory CHECK ((provider = 'entra_id') = (directory_id IS NOT NULL)),
    CONSTRAINT chk_tenant_sso_drafts_tested CHECK (tested_revision IS NULL OR (tested_revision = revision AND tested_at IS NOT NULL
        AND tested_account IS NOT NULL AND (provider = 'entra_id' OR tested_workspace_domain IS NOT NULL)))
);
-- The sweep reads drafts of every organization by age.
CREATE INDEX idx_tenant_sso_drafts_updated ON tenant_sso_drafts (updated_at);
COMMENT ON TABLE tenant_sso_drafts IS
    'Sign-in setups an organization prepared and has not turned on. Nobody signs in with a row of this table.';
COMMENT ON COLUMN tenant_sso_drafts.revision IS
    'Saved version. It moves on with an edit, a send-back and when the platform stops a connection; a passed test belongs to one.';
COMMENT ON COLUMN tenant_sso_drafts.tested_account IS
    'Address that signed in at the provider in the passed test. Personal data: never in the audit log.';

CREATE POLICY tenant_sso_drafts_tenant_isolation ON tenant_sso_drafts
    USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
        OR (current_setting('app.is_platform_admin', true) = 'true'));

ALTER TABLE tenant_identity_providers ADD COLUMN set_up_by_organization_at timestamptz;
COMMENT ON COLUMN tenant_identity_providers.set_up_by_organization_at IS
    'When an owner of the organization turned this connection on from its own setup. NULL for a connection a platform administrator set up or changed since.';
