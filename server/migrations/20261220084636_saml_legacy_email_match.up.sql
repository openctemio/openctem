-- SAML connections identify a returning user by a stable subject: the
-- Entra ID object id or a persistent NameID. A connection whose identity
-- provider sends neither used to find the account by its email address.
--
-- legacy_email_match is false for every configuration, existing ones
-- included: a sign-in without a stable subject is refused. Admins set the
-- NameID format to Persistent at their identity provider before upgrading.
--
-- Additive and metadata-only (constant default, no table rewrite). No
-- existing value is rewritten.

ALTER TABLE saml_providers ADD COLUMN IF NOT EXISTS legacy_email_match boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN saml_providers.legacy_email_match IS
    'Finds an account by email when the assertion has no stable subject; false for every configuration, cleared on every saved change';
