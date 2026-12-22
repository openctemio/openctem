DROP TABLE IF EXISTS ai_assistant_messages;
DROP TABLE IF EXISTS ai_assistant_conversations;
ALTER TABLE tenant_ai_settings DROP CONSTRAINT IF EXISTS chk_tenant_ai_settings_assistant_object;
ALTER TABLE tenant_ai_settings DROP COLUMN IF EXISTS assistant;
