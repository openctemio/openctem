-- A plain index on findings.file_path that no query uses: the filters are
-- ILIKE (idx_findings_file_path_trgm serves them). It also cannot hold an
-- address over about 2,700 bytes, so such a finding could not be stored.
-- Dropped CONCURRENTLY: no lock that blocks findings.
DROP INDEX CONCURRENTLY IF EXISTS idx_findings_file_path;
