CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_secret_service_valid ON findings USING btree (secret_service, secret_valid) WHERE ((finding_type)::text = 'secret'::text);
