DROP TABLE IF EXISTS tenant_trust_request_log;
-- Requests with no home cannot be kept under NOT NULL.
DELETE FROM tenant_trusts WHERE home_tenant_id IS NULL;
ALTER TABLE tenant_trusts DROP CONSTRAINT IF EXISTS chk_tenant_trusts_no_home;
DROP INDEX IF EXISTS uq_tenant_trusts_host_domain;
ALTER TABLE tenant_trusts DROP COLUMN IF EXISTS home_domain;
ALTER TABLE tenant_trusts ALTER COLUMN home_tenant_id SET NOT NULL;
