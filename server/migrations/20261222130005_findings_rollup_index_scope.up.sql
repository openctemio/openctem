-- The roll-up index of findings, with asset_out_of_scope added: every default
-- list count, stat and dashboard query now also filters on it, and without
-- the column those reads go from the index to the table (60 ms to 140 ms at
-- 200,000 findings). The next migration drops the index this one replaces.
-- CONCURRENTLY: no write lock on a live table (0.8 s at 350,000 findings).
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_tenant_rollup
    ON findings (tenant_id)
    INCLUDE (severity, status, source, is_in_kev, epss_score, sla_status, asset_id, priority_class, branch_only,
             created_at, resolved_at, cve_id, cvss_score, vulnerability_id, asset_out_of_scope);
