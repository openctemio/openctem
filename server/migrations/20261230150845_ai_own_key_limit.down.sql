ALTER TABLE ai_triage_budgets DROP COLUMN IF EXISTS own_tokens_used;
ALTER TABLE tenant_ai_settings DROP COLUMN IF EXISTS own_monthly_tokens;
