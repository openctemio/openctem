CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_compliance_framework_result ON findings USING btree (compliance_framework, compliance_result) WHERE ((finding_type)::text = 'compliance'::text);
