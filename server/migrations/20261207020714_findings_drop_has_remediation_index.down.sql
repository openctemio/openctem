CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_has_remediation ON findings USING btree (tenant_id) WHERE ((remediation IS NOT NULL) AND (remediation <> '{}'::jsonb));
