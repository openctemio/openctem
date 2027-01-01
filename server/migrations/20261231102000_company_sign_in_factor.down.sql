-- An authenticator that counted only in some organizations must not count
-- everywhere after a rollback: it is removed, and its owner sets it up again.
DELETE FROM user_mfa_recovery_codes WHERE user_id IN (SELECT user_id FROM user_mfa WHERE organization_only);
DELETE FROM user_mfa WHERE organization_only;

-- A stamp that stood for one organization must not stand for all of them.
UPDATE sessions SET step_up_at = NULL WHERE step_up_tenant_id IS NOT NULL;
ALTER TABLE sessions DROP COLUMN IF EXISTS step_up_tenant_id;
ALTER TABLE sessions DROP COLUMN IF EXISTS step_up_by_provider;
ALTER TABLE sessions DROP COLUMN IF EXISTS idp_auth_time_stated;
ALTER TABLE sessions DROP COLUMN IF EXISTS second_step_limited;
DROP TABLE IF EXISTS user_proof_codes;
DROP TABLE IF EXISTS user_mfa_organizations;
ALTER TABLE user_mfa DROP COLUMN IF EXISTS organization_only;
