-- The values of a pending MCP write action may take 32 KiB instead of 16: the
-- longest comment (4000 characters) of four-byte characters plus the finding
-- title did not fit, and a confirmation that does not fit is refused.
--
-- expand-contract-ok: the check only becomes wider; a server that writes at most 16 KiB is not affected
-- lock-ok(validate): rows live minutes and are purged after a day, so the table holds a handful
ALTER TABLE mcp_action_confirmations DROP CONSTRAINT IF EXISTS chk_mcp_action_confirmations_summary_params;
ALTER TABLE mcp_action_confirmations ADD CONSTRAINT chk_mcp_action_confirmations_summary_params
    CHECK (summary_params IS NULL OR (jsonb_typeof(summary_params) = 'object' AND pg_column_size(summary_params) <= 32768)) NOT VALID;
ALTER TABLE mcp_action_confirmations VALIDATE CONSTRAINT chk_mcp_action_confirmations_summary_params;
