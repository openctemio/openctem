-- SAML connections identify a returning user by a stable subject: the
-- Entra ID object id or a persistent NameID. A connection whose identity
-- provider sends neither used to find the account by its email address.
--
-- legacy_email_match keeps that rule only for configurations that exist now,
-- until their next saved change (the repository writes false on every
-- update), and never for an account that already has a stable subject bound
-- in the organization. Configurations created from now on get false.
--
-- Additive and metadata-only: the column is added with DEFAULT true (no table
-- rewrite: existing rows read true), then the default becomes false for new
-- rows. No existing value is rewritten.

ALTER TABLE saml_providers ADD COLUMN IF NOT EXISTS legacy_email_match boolean NOT NULL DEFAULT true;
ALTER TABLE saml_providers ALTER COLUMN legacy_email_match SET DEFAULT false;

COMMENT ON COLUMN saml_providers.legacy_email_match IS
    'Older configuration that still finds an account by email when the assertion has no stable subject; cleared on the next saved change';
