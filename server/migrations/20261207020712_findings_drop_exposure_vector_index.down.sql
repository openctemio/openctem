CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_exposure_vector ON findings USING btree (exposure_vector);
