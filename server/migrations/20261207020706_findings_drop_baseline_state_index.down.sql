CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_baseline_state ON findings USING btree (baseline_state) WHERE (baseline_state IS NOT NULL);
