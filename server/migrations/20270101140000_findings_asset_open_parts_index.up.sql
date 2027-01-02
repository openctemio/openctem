-- The open findings of an asset are now also counted in two parts (work and
-- informational), which reads priority_class and practice. Without them in the
-- index, every count per asset goes back to the findings table. This index is
-- idx_findings_asset_open_cover with those two columns; the next migration
-- drops the old one.
--
-- Live impact: built CONCURRENTLY, so findings stays readable and writable
-- while it builds; the only statement in this file because CONCURRENTLY cannot
-- run inside a transaction. No data changes.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_asset_open_parts
    ON findings (asset_id, tenant_id)
    INCLUDE (severity, priority_class, practice, is_in_kev, exploit_available, epss_score, source, status,
             verification_state, branch_only, pentest_campaign_id, id, asset_out_of_scope)
    WHERE status IN ('new', 'confirmed', 'in_progress', 'fix_applied') AND NOT branch_only;
