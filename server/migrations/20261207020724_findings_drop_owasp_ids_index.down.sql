CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_owasp_ids ON findings USING gin (owasp_ids);
