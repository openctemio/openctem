CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_tenant_rollup_cover
    ON findings (tenant_id)
    INCLUDE (severity, status, source, is_in_kev, epss_score, sla_status, asset_id, priority_class, branch_only,
             created_at, resolved_at, cve_id, cvss_score, vulnerability_id);
