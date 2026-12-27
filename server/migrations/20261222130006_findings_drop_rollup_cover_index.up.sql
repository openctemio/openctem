-- idx_findings_tenant_rollup has every column this index had, plus
-- asset_out_of_scope. Dropped CONCURRENTLY: no lock that blocks findings.
DROP INDEX CONCURRENTLY IF EXISTS idx_findings_tenant_rollup_cover;
