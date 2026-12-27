-- Whether an application asks its person before each comment, as the person
-- decided on their page "Connected applications" (docs/specs/ai-acts.md).
-- NULL: they did not decide.
--
-- Live impact: a column without a default; no row is rewritten.
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS ask_first boolean;
COMMENT ON COLUMN mcp_oauth_grants.ask_first IS
    'The person decided that the application asks before each comment (true) or does not (false); NULL: not decided.';
