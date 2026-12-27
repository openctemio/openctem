-- The open findings of an asset, with the columns the asset list, the asset
-- figures and the attack-path graph count them by. Those reads run once per
-- asset; with this index they read a few index pages instead of every
-- findings row of the asset.
--
-- The predicate is the one of the queries: the open statuses
-- (vulnerability.OpenStatusSQL) and not branch_only. source,
-- pentest_campaign_id and id are there for members: the campaign rule reads
-- them. asset_out_of_scope is there for the attack-path count, which leaves
-- those findings out. One column missing sends a count back to the table.
--
-- CONCURRENTLY keeps the table readable and writable while it builds; it
-- cannot run in a transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_asset_open_cover
    ON findings (asset_id, tenant_id)
    INCLUDE (severity, is_in_kev, exploit_available, epss_score, source, status, verification_state, branch_only,
             pentest_campaign_id, id, asset_out_of_scope)
    WHERE status IN ('new', 'confirmed', 'in_progress', 'fix_applied') AND NOT branch_only;
