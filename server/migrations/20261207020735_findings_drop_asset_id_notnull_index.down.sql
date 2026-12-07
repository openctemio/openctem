CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_asset_id_notnull ON findings USING btree (asset_id, status) WHERE (asset_id IS NOT NULL);
