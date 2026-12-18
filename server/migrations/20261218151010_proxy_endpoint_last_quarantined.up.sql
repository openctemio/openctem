-- When a proxy endpoint was last quarantined, kept across probation and
-- promotion: the proxies page shows a proxy that is healthy now but was out
-- recently, instead of "healthy" alone.
ALTER TABLE proxy_endpoints ADD COLUMN IF NOT EXISTS last_quarantined_at timestamptz;

-- Endpoints quarantined now were last quarantined when their state changed.
UPDATE proxy_endpoints SET last_quarantined_at = state_changed_at
 WHERE state = 'quarantined' AND last_quarantined_at IS NULL;
