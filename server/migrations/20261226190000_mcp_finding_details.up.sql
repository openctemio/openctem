-- A person may let one connected AI application read the details of findings,
-- while the organization allows it. The value is the moment the
-- organization's switch was turned on that the person agreed under, so
-- turning the switch off and on again asks every person again. NULL for every
-- existing row: no connection reads details. No default, so no table rewrite.
ALTER TABLE mcp_oauth_requests ADD COLUMN IF NOT EXISTS finding_details timestamptz;
ALTER TABLE mcp_oauth_grants ADD COLUMN IF NOT EXISTS finding_details timestamptz;
