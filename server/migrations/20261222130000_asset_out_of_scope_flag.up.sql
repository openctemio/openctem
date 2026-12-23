-- One derived flag says an asset is out of scope, and a copy of it sits on
-- the rows that hang off the asset, so every list and count can leave
-- out-of-scope work out with one boolean instead of matching every exclusion
-- against every row. Design: docs/rfcs/RFC-054-scope-model.md, section 23.
--
-- The scope effects reconciler is the only writer: it sets the asset columns
-- from the exclusions, the "not ours" decisions and the archived status, and
-- brings the copies in line, in batches. Nothing is backfilled here. The
-- flag never authorizes a scan (the gate matches the exclusions itself) and
-- never widens what a member may read.
ALTER TABLE assets
    ADD COLUMN IF NOT EXISTS out_of_scope_kind TEXT,
    ADD COLUMN IF NOT EXISTS out_of_scope_since TIMESTAMPTZ;

ALTER TABLE assets
    ADD CONSTRAINT chk_assets_out_of_scope CHECK (
        (out_of_scope_kind IS NULL) = (out_of_scope_since IS NULL)
        AND (out_of_scope_kind IS NULL
             OR out_of_scope_kind IN ('not_ours', 'retired', 'do_not_scan', 'archived'))) NOT VALID;

COMMENT ON COLUMN assets.out_of_scope_kind IS
    'Why the asset is out of scope (not_ours, retired, do_not_scan, archived); NULL when it is not. Derived by the scope effects reconciler. Hides work, never authorizes a scan.';
COMMENT ON COLUMN assets.out_of_scope_since IS
    'Since when the asset has been out of scope without a break, whatever the reason.';

ALTER TABLE findings ADD COLUMN IF NOT EXISTS asset_out_of_scope BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE exposure_events ADD COLUMN IF NOT EXISTS asset_out_of_scope BOOLEAN NOT NULL DEFAULT false;

COMMENT ON COLUMN findings.asset_out_of_scope IS
    'Copy of assets.out_of_scope_kind IS NOT NULL for the finding''s asset.';
COMMENT ON COLUMN exposure_events.asset_out_of_scope IS
    'Copy of assets.out_of_scope_kind IS NOT NULL for the exposure''s asset.';

-- A row that is created on, or moved to, an asset takes that asset's flag,
-- whatever path writes it. The lookups are pinned to the row's own tenant.
--
-- New rows: once per statement. The assets of all new rows are looked up
-- together, and only rows of a hidden asset are written again, so an import
-- pays next to nothing.
CREATE OR REPLACE FUNCTION flag_new_out_of_scope_rows()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_assets uuid[];
    v_keep   text;
    v_only   text;
BEGIN
    SELECT array_agg(a.id) INTO v_assets
    FROM (SELECT DISTINCT n.tenant_id, n.asset_id FROM new_rows n) c
    JOIN assets a ON a.id = c.asset_id AND a.tenant_id = c.tenant_id
    WHERE a.out_of_scope_kind IS NOT NULL;
    IF v_assets IS NULL THEN
        RETURN NULL;
    END IF;
    -- The flag is not an edit of the row.
    v_keep := COALESCE(current_setting('app.findings_keep_row_version', true), '');
    v_only := COALESCE(current_setting('app.out_of_scope_flag_only', true), '');
    PERFORM set_config('app.findings_keep_row_version', 'on', true);
    PERFORM set_config('app.out_of_scope_flag_only', 'on', true);
    EXECUTE format('UPDATE %I SET asset_out_of_scope = true WHERE id = ANY($1) AND NOT asset_out_of_scope', TG_TABLE_NAME)
        USING ARRAY(SELECT n.id FROM new_rows n WHERE n.asset_id = ANY(v_assets));
    PERFORM set_config('app.findings_keep_row_version', v_keep, true);
    PERFORM set_config('app.out_of_scope_flag_only', v_only, true);
    RETURN NULL;
END;
$$;

-- A row moved to another asset: only then, one row at a time.
CREATE OR REPLACE FUNCTION copy_asset_out_of_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.asset_out_of_scope := NEW.asset_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM assets a
        WHERE a.id = NEW.asset_id AND a.tenant_id = NEW.tenant_id AND a.out_of_scope_kind IS NOT NULL);
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_findings_asset_out_of_scope_insert ON findings;
CREATE TRIGGER trg_findings_asset_out_of_scope_insert
    AFTER INSERT ON findings REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION flag_new_out_of_scope_rows();
DROP TRIGGER IF EXISTS trg_findings_asset_out_of_scope ON findings;
CREATE TRIGGER trg_findings_asset_out_of_scope
    BEFORE UPDATE OF asset_id ON findings
    FOR EACH ROW WHEN (OLD.asset_id IS DISTINCT FROM NEW.asset_id) EXECUTE FUNCTION copy_asset_out_of_scope();

DROP TRIGGER IF EXISTS trg_exposure_events_asset_out_of_scope_insert ON exposure_events;
CREATE TRIGGER trg_exposure_events_asset_out_of_scope_insert
    AFTER INSERT ON exposure_events REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION flag_new_out_of_scope_rows();
DROP TRIGGER IF EXISTS trg_exposure_events_asset_out_of_scope ON exposure_events;
CREATE TRIGGER trg_exposure_events_asset_out_of_scope
    BEFORE UPDATE OF asset_id ON exposure_events
    FOR EACH ROW WHEN (OLD.asset_id IS DISTINCT FROM NEW.asset_id) EXECUTE FUNCTION copy_asset_out_of_scope();

-- Going out of scope or coming back is not an edit: updated_at keeps its
-- value when the flag is all that changes, or a mass change would look like
-- every row was edited today. The two writers of the flag (the reconciler and
-- the insert trigger above) say so with app.out_of_scope_flag_only; any other
-- update sets updated_at as before, whether or not it changes the flag.
CREATE OR REPLACE TRIGGER trigger_assets_updated_at
    BEFORE UPDATE ON assets
    FOR EACH ROW WHEN (OLD.out_of_scope_kind IS NOT DISTINCT FROM NEW.out_of_scope_kind
        OR current_setting('app.out_of_scope_flag_only', true) IS DISTINCT FROM 'on')
    EXECUTE FUNCTION update_updated_at_column();
CREATE OR REPLACE TRIGGER trigger_findings_updated_at
    BEFORE UPDATE ON findings
    FOR EACH ROW WHEN (OLD.asset_out_of_scope = NEW.asset_out_of_scope
        OR current_setting('app.out_of_scope_flag_only', true) IS DISTINCT FROM 'on')
    EXECUTE FUNCTION update_updated_at_column();
CREATE OR REPLACE TRIGGER trigger_exposure_events_updated_at
    BEFORE UPDATE ON exposure_events
    FOR EACH ROW WHEN (OLD.asset_out_of_scope = NEW.asset_out_of_scope
        OR current_setting('app.out_of_scope_flag_only', true) IS DISTINCT FROM 'on')
    EXECUTE FUNCTION update_updated_at_column();

-- The dashboard facts of an asset are recomputed when it, or one of its
-- findings, goes out of scope or comes back.
DROP TRIGGER IF EXISTS trg_assets_dash_out_of_scope ON assets;
CREATE TRIGGER trg_assets_dash_out_of_scope
    AFTER UPDATE OF out_of_scope_kind ON assets
    FOR EACH ROW WHEN ((OLD.out_of_scope_kind IS NULL) IS DISTINCT FROM (NEW.out_of_scope_kind IS NULL))
    EXECUTE FUNCTION dash_mark_asset_update();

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
                    resolved_at, last_reopened_at, practice, asset_out_of_scope FROM new_rows
             EXCEPT
             SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice, asset_out_of_scope FROM old_rows)
            UNION ALL
            (SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice, asset_out_of_scope FROM old_rows
             EXCEPT
             SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice, asset_out_of_scope FROM new_rows)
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
