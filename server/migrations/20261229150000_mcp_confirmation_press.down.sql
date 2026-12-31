ALTER TABLE mcp_action_confirmations
    DROP CONSTRAINT IF EXISTS chk_mcp_action_confirmations_sizes;
ALTER TABLE mcp_action_confirmations
    DROP COLUMN IF EXISTS result,
    DROP COLUMN IF EXISTS view_digest,
    DROP COLUMN IF EXISTS items,
    DROP COLUMN IF EXISTS args;
