-- Certificate authorities of an own AI connection, for a gateway whose certificate a
-- private authority issued (docs/architecture/ai-triage.md). They are public
-- certificates, trusted for this connection only.
--
-- Live impact: constant default, so no row is rewritten. No stored value changes.

ALTER TABLE tenant_ai_settings
    ADD COLUMN IF NOT EXISTS ca_pem TEXT NOT NULL DEFAULT '';

COMMENT ON COLUMN tenant_ai_settings.ca_pem IS 'Certificate authorities (PEM) trusted for the own AI connection only. Empty: the system''s.';
