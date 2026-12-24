-- Extra headers of an own AI connection, for a gateway that wants a key of its own
-- beside the provider's (docs/architecture/ai-triage.md). The values are
-- encrypted like key_enc; the names are shown.
--
-- Live impact: constant defaults, so no row is rewritten. No stored value changes.

ALTER TABLE tenant_ai_settings
    ADD COLUMN IF NOT EXISTS headers_enc TEXT,
    ADD COLUMN IF NOT EXISTS header_names TEXT[] NOT NULL DEFAULT '{}';

COMMENT ON COLUMN tenant_ai_settings.headers_enc IS 'Extra headers at an own address: a JSON object of name and value, encrypted with APP_ENCRYPTION_KEY.';
COMMENT ON COLUMN tenant_ai_settings.header_names IS 'The names of the extra headers, for display.';
