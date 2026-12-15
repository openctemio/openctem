CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_tenant_native_vuln_id ON findings USING btree (tenant_id, native_scheme, native_vuln_id) WHERE (native_vuln_id IS NOT NULL);
