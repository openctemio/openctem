CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_secret_type ON findings USING btree (secret_type) WHERE ((finding_type)::text = 'secret'::text);
