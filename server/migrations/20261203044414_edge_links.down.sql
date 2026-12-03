ALTER TABLE finding_source_records DROP CONSTRAINT IF EXISTS chk_finding_source_records_stale_reason;
ALTER TABLE finding_source_records DROP COLUMN IF EXISTS stale_reason;
ALTER TABLE finding_source_records DROP COLUMN IF EXISTS stale_at;
DROP TABLE IF EXISTS edge_sync_objects;
DROP TABLE IF EXISTS edge_links;
