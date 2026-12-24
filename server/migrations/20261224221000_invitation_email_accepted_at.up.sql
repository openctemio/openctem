-- When the mail server accepted the invitation's e-mail, for the token the
-- invitation holds now (docs/specs/invitation-mail-result.md). NULL: not
-- known. A nullable column without a default: no row is rewritten.
ALTER TABLE tenant_invitations ADD COLUMN IF NOT EXISTS email_accepted_at timestamptz;

COMMENT ON COLUMN tenant_invitations.email_accepted_at IS
    'When the mail server accepted the e-mail that carries the current token. Cleared when the token changes. NULL: not known.';
