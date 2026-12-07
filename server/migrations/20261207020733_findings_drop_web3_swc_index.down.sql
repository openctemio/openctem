CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_web3_swc ON findings USING btree (web3_swc_id) WHERE (web3_swc_id IS NOT NULL);
