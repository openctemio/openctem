-- The values of a pending change may take 128 KiB instead of 32: a list of 50
-- pairs of findings names both findings of every pair, and a confirmation that
-- does not fit is refused. Text of an application keeps its limit in the server.
--
-- expand-contract-ok: the check only becomes wider; a server that writes at most 32 KiB is not affected
-- lock-ok(validate): rows live minutes and are purged after a day, so the table holds a handful
ALTER TABLE mcp_action_confirmations DROP CONSTRAINT IF EXISTS chk_mcp_action_confirmations_summary_params;
ALTER TABLE mcp_action_confirmations ADD CONSTRAINT chk_mcp_action_confirmations_summary_params
    CHECK (summary_params IS NULL OR (jsonb_typeof(summary_params) = 'object' AND pg_column_size(summary_params) <= 131072)) NOT VALID;
ALTER TABLE mcp_action_confirmations VALIDATE CONSTRAINT chk_mcp_action_confirmations_summary_params;
