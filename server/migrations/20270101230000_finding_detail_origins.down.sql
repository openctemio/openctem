SET LOCAL lock_timeout = '5s';

ALTER TABLE finding_source_records DROP COLUMN IF EXISTS owasp_ids, DROP COLUMN IF EXISTS cwe_ids;
ALTER TABLE findings DROP COLUMN IF EXISTS detail_origins;
