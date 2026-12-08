-- CVE ids in byte order (COLLATE "C"), as the collector orders them, so the
-- chunk ledger can read the records inside a chunk's id range (RFC-143
-- §14.3). Removed with the legacy catalog tables (RFC-143 PR 6).
--
-- Live impact: built CONCURRENTLY (no write lock); about 360k rows, ~20 MB.
-- The only statement in this file.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_cve_records_cve_id_c ON cve_records (cve_id COLLATE "C");
