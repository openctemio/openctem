-- An own AI connection may speak the Google Gemini format at an own address
-- (docs/architecture/ai-triage.md).
--
-- Live impact: one row per organization, no stored value changes.
-- expand-contract-ok: the list only widens; the old API never writes the new value

ALTER TABLE tenant_ai_settings DROP CONSTRAINT IF EXISTS tenant_ai_settings_provider_check;
-- lock-ok(constraint): one row per organization, the check takes milliseconds
ALTER TABLE tenant_ai_settings ADD CONSTRAINT tenant_ai_settings_provider_check
    CHECK (provider IN ('', 'claude', 'openai', 'gemini', 'openai_compatible', 'anthropic_compatible', 'openai_responses',
                        'gemini_compatible'));
