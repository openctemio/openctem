CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_misconfig_resource_type ON findings USING btree (misconfig_resource_type) WHERE (misconfig_resource_type IS NOT NULL);
