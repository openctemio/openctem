-- Fails while a finding with an address over about 2,700 bytes is stored; the
-- API does not need the index, so leave it out in that case.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_file_path ON findings USING btree (file_path);
