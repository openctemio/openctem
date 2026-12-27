-- A connection in the Gemini format at an own address cannot be kept by the older
-- version: it is turned off, never sent elsewhere.
UPDATE tenant_ai_settings SET source = 'off', provider = '', base_url = '', key_enc = NULL, key_last4 = ''
 WHERE provider = 'gemini_compatible';

ALTER TABLE tenant_ai_settings DROP CONSTRAINT IF EXISTS tenant_ai_settings_provider_check;
ALTER TABLE tenant_ai_settings ADD CONSTRAINT tenant_ai_settings_provider_check
    CHECK (provider IN ('', 'claude', 'openai', 'gemini', 'openai_compatible', 'anthropic_compatible', 'openai_responses'));
