CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_cwe_ids ON findings USING gin (cwe_ids);
