-- OIDC client secret expiry (docs/specs/identity-provider-sign-in.md, R9 to
-- R11): the date an administrator entered, and the tightest notice (30, 7, 1 or
-- 0 days) already sent to the owners for the current secret and date.
--
-- Live impact: two nullable columns, catalog change only; the table holds a few
-- rows per organization. No data is changed.
ALTER TABLE tenant_identity_providers
    ADD COLUMN IF NOT EXISTS client_secret_expires_on date,
    ADD COLUMN IF NOT EXISTS client_secret_notice_days smallint
        CHECK (client_secret_notice_days IS NULL OR client_secret_notice_days BETWEEN 0 AND 30);
COMMENT ON COLUMN tenant_identity_providers.client_secret_expires_on IS 'The day the client secret stops working at the provider, as entered; NULL: not known';
COMMENT ON COLUMN tenant_identity_providers.client_secret_notice_days IS 'The tightest expiry notice already sent for this secret and date; NULL: none yet';
