CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_tags ON findings USING gin (tags);
