ALTER TABLE tenant_identity_providers
    DROP COLUMN IF EXISTS client_secret_notice_days,
    DROP COLUMN IF EXISTS client_secret_expires_on;
