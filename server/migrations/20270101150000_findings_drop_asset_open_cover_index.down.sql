CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_asset_open_cover
    ON findings (asset_id, tenant_id)
    INCLUDE (severity, is_in_kev, exploit_available, epss_score, source, status, verification_state, branch_only,
             pentest_campaign_id, id, asset_out_of_scope)
    WHERE status IN ('new', 'confirmed', 'in_progress', 'fix_applied') AND NOT branch_only;
