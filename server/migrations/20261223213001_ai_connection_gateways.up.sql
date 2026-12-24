-- An organization's own AI connection can be a gateway: the Anthropic format at
-- an own address, where the key goes, requests a minute and the time for an
-- answer (docs/architecture/ai-triage.md).
--
-- Live impact: constant defaults, so no row is rewritten. The table holds one
-- row per organization. No stored value changes.
-- expand-contract-ok: the list only widens; the old API never writes the new value

ALTER TABLE tenant_ai_settings
    ADD COLUMN IF NOT EXISTS sign_in TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS calls_per_minute INTEGER,
    ADD COLUMN IF NOT EXISTS answer_seconds INTEGER;

ALTER TABLE tenant_ai_settings DROP CONSTRAINT IF EXISTS tenant_ai_settings_provider_check;
-- lock-ok(constraint): one row per organization, the checks take milliseconds
ALTER TABLE tenant_ai_settings
    ADD CONSTRAINT tenant_ai_settings_provider_check
        CHECK (provider IN ('', 'claude', 'openai', 'gemini', 'openai_compatible', 'anthropic_compatible')),
    ADD CONSTRAINT chk_tenant_ai_settings_sign_in CHECK (sign_in ~ '^[a-z0-9_-]{0,64}$'),
    ADD CONSTRAINT chk_tenant_ai_settings_calls_per_minute CHECK (calls_per_minute BETWEEN 1 AND 6000),
    ADD CONSTRAINT chk_tenant_ai_settings_answer_seconds CHECK (answer_seconds BETWEEN 10 AND 600);

COMMENT ON COLUMN tenant_ai_settings.sign_in IS 'Where the key goes at an own address: empty for the way of the format, bearer, none, or the name of a header.';
COMMENT ON COLUMN tenant_ai_settings.calls_per_minute IS 'Requests a minute from each API process; NULL: the limit of the platform.';
COMMENT ON COLUMN tenant_ai_settings.answer_seconds IS 'How long an answer may take; NULL: the default.';
