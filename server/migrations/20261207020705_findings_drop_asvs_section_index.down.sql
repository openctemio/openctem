CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_asvs_section ON findings USING btree (asvs_section) WHERE (asvs_section IS NOT NULL);
