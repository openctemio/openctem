-- A confirmation is open for five minutes: one that no longer fits is dropped,
-- the application asks again.
DELETE FROM mcp_action_confirmations WHERE pg_column_size(summary_params) > 16384;
ALTER TABLE mcp_action_confirmations DROP CONSTRAINT IF EXISTS chk_mcp_action_confirmations_summary_params;
ALTER TABLE mcp_action_confirmations ADD CONSTRAINT chk_mcp_action_confirmations_summary_params
    CHECK (summary_params IS NULL OR (jsonb_typeof(summary_params) = 'object' AND pg_column_size(summary_params) <= 16384)) NOT VALID;
ALTER TABLE mcp_action_confirmations VALIDATE CONSTRAINT chk_mcp_action_confirmations_summary_params;
