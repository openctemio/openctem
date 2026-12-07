CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_tenant_vex_status ON findings USING btree (tenant_id, vex_status) WHERE (vex_status IS NOT NULL);
