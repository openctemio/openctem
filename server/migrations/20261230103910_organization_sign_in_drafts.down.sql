SET LOCAL lock_timeout = '2s';

ALTER TABLE tenant_identity_providers DROP COLUMN IF EXISTS set_up_by_organization_at;
DROP TABLE IF EXISTS tenant_sso_drafts;
