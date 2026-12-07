CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_compliance_control ON findings USING btree (compliance_control_id) WHERE (compliance_control_id IS NOT NULL);
