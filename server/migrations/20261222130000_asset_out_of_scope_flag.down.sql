-- updated_at is set by every update again.
CREATE OR REPLACE TRIGGER trigger_exposure_events_updated_at
    BEFORE UPDATE ON exposure_events
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
CREATE OR REPLACE TRIGGER trigger_findings_updated_at
    BEFORE UPDATE ON findings
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
CREATE OR REPLACE TRIGGER trigger_assets_updated_at
    BEFORE UPDATE ON assets
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

DROP TRIGGER IF EXISTS trg_assets_dash_out_of_scope ON assets;
CREATE OR REPLACE FUNCTION public.dash_mark_from_finding_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- A changed finding is on one side and not on the other: both its old and
    -- its new asset are marked.
    INSERT INTO dash_dirty_assets (tenant_id, asset_id, reasons)
    SELECT c.tenant_id, c.asset_id, 1
    FROM (
        SELECT DISTINCT x.tenant_id, COALESCE(x.asset_id, '00000000-0000-0000-0000-000000000000'::uuid) AS asset_id
        FROM (
            (SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice FROM new_rows
             EXCEPT
             SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice FROM old_rows)
            UNION ALL
            (SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice FROM old_rows
             EXCEPT
             SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice FROM new_rows)
        ) x
    ) c
    WHERE EXISTS (SELECT 1 FROM tenants t WHERE t.id = c.tenant_id)
      AND NOT EXISTS (
        SELECT 1 FROM dash_dirty_assets d
        WHERE d.tenant_id = c.tenant_id AND d.asset_id = c.asset_id AND d.reasons & 1 = 1
        LIMIT 1
        FOR KEY SHARE SKIP LOCKED)
    ORDER BY c.tenant_id, c.asset_id;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_exposure_events_asset_out_of_scope ON exposure_events;
DROP TRIGGER IF EXISTS trg_findings_asset_out_of_scope ON findings;
DROP TRIGGER IF EXISTS trg_exposure_events_asset_out_of_scope_insert ON exposure_events;
DROP TRIGGER IF EXISTS trg_findings_asset_out_of_scope_insert ON findings;
DROP FUNCTION IF EXISTS copy_asset_out_of_scope();
DROP FUNCTION IF EXISTS flag_new_out_of_scope_rows();
-- The flags are derived: the reconciler of the newer version sets them again.
ALTER TABLE exposure_events DROP COLUMN IF EXISTS asset_out_of_scope;
ALTER TABLE findings DROP COLUMN IF EXISTS asset_out_of_scope;
ALTER TABLE assets DROP CONSTRAINT IF EXISTS chk_assets_out_of_scope;
ALTER TABLE assets DROP COLUMN IF EXISTS out_of_scope_since;
ALTER TABLE assets DROP COLUMN IF EXISTS out_of_scope_kind;
