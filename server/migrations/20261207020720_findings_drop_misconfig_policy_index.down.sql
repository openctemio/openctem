CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_misconfig_policy ON findings USING btree (misconfig_policy_id) WHERE ((finding_type)::text = 'misconfiguration'::text);
