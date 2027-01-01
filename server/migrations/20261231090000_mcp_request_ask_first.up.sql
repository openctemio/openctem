-- The person may ask at consent to be asked before each change of the
-- application. The request keeps the choice until the connection is made.
ALTER TABLE mcp_oauth_requests
    ADD COLUMN IF NOT EXISTS ask_first BOOLEAN NOT NULL DEFAULT FALSE;
