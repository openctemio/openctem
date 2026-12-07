CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_secret_valid ON findings USING btree (tenant_id, secret_valid) WHERE (((finding_type)::text = 'secret'::text) AND (secret_valid IS NOT NULL));
