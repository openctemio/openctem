-- An organization that uses its own AI provider key is not counted against the
-- platform's monthly token limit. It may set its own monthly stopping point
-- (own_monthly_tokens, 0 = none), and what its own key used is counted apart
-- (docs/architecture/ai-triage.md).
--
-- Live impact: two constant-default column additions (no table rewrite) and one
-- UPDATE of the current month's budget rows of the organizations on their own
-- key, at most one row each. Their usage of this month so far is copied to the
-- own count so it does not start from zero; the platform count stays.

ALTER TABLE tenant_ai_settings
    ADD COLUMN own_monthly_tokens BIGINT NOT NULL DEFAULT 0
        CHECK (own_monthly_tokens BETWEEN 0 AND 1000000000000);
COMMENT ON COLUMN tenant_ai_settings.own_monthly_tokens IS 'Monthly tokens at which the organization stops calls with its own key; 0 = none.';

ALTER TABLE ai_triage_budgets
    ADD COLUMN own_tokens_used BIGINT NOT NULL DEFAULT 0;
COMMENT ON COLUMN ai_triage_budgets.own_tokens_used IS 'Tokens used with the organization''s own AI key this month; tokens_used counts the platform''s key.';

UPDATE ai_triage_budgets b SET own_tokens_used = b.tokens_used -- lock-ok(dml): at most one row per organization on its own key
  FROM tenant_ai_settings s
 WHERE s.tenant_id = b.tenant_id AND s.source = 'own' AND b.tokens_used > 0
   AND b.period_start = date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
