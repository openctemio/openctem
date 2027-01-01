-- A confirmed change of an AI application is carried out on the press
-- (docs/specs/agent-press.md), so the row holds what runs and what became of it.
--
-- Live impact: columns without a default. Until now a row lived minutes and was
-- purged after a day, so the table holds a handful and no check takes long. From
-- here on a change that was carried out stays 30 days: a later migration must
-- not count on a small table.
ALTER TABLE mcp_action_confirmations
    ADD COLUMN IF NOT EXISTS args        text,
    ADD COLUMN IF NOT EXISTS items       jsonb,
    ADD COLUMN IF NOT EXISTS view_digest varchar(64),
    ADD COLUMN IF NOT EXISTS result      jsonb;

ALTER TABLE mcp_action_confirmations DROP CONSTRAINT IF EXISTS chk_mcp_action_confirmations_sizes;
ALTER TABLE mcp_action_confirmations ADD CONSTRAINT chk_mcp_action_confirmations_sizes
    CHECK ((args IS NULL OR octet_length(args) <= 131072)
       AND (items IS NULL OR (jsonb_typeof(items) = 'array' AND octet_length(items::text) <= 1048576))
       AND (result IS NULL OR (jsonb_typeof(result) = 'object' AND octet_length(result::text) <= 1048576))) NOT VALID;
-- lock-ok(validate): the table holds a handful of rows
ALTER TABLE mcp_action_confirmations VALIDATE CONSTRAINT chk_mcp_action_confirmations_sizes;

COMMENT ON COLUMN mcp_action_confirmations.args IS 'Canonical arguments the tool runs with; removed a day after expires_at.';
COMMENT ON COLUMN mcp_action_confirmations.items IS 'The records of the change, each with its values before and after.';
COMMENT ON COLUMN mcp_action_confirmations.view_digest IS 'Version of what the person is shown; the press names it.';
COMMENT ON COLUMN mcp_action_confirmations.result IS 'What became of it; NULL while it runs or when the server stopped in between.';
