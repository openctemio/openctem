CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_web3_contract ON findings USING btree (web3_contract_address) WHERE ((finding_type)::text = 'web3'::text);
