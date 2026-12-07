CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_remediation ON findings USING btree (remediation_type, fix_complexity) WHERE (remediation_type IS NOT NULL);
