SET LOCAL lock_timeout = '2s';

ALTER TABLE sso_pending_changes DROP COLUMN IF EXISTS closed_reason;
ALTER TABLE sessions DROP COLUMN IF EXISTS idp_connection_id;
DROP TABLE IF EXISTS tenant_sso_locks;
