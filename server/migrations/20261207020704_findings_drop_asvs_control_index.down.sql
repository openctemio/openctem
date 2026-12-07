CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_asvs_control ON findings USING btree (asvs_control_id) WHERE (asvs_control_id IS NOT NULL);
