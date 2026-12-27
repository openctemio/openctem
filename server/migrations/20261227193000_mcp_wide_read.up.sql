-- What a person chose about "Read for you" when an AI application asked for it
-- beside narrower reading: true with it, false without it. NULL: the choice was
-- not offered or not answered, as for every existing row. The next consent for
-- the same application starts from the last answer. No default, so no table
-- rewrite.
ALTER TABLE mcp_oauth_requests ADD COLUMN IF NOT EXISTS wide_read boolean;
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS wide_read boolean;
