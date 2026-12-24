-- Back to "every reason hides", written out in each place. The reconciler of that
-- version sets the copies again.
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

CREATE OR REPLACE TRIGGER trg_assets_dash_out_of_scope
    AFTER UPDATE OF out_of_scope_kind ON assets
    FOR EACH ROW WHEN ((OLD.out_of_scope_kind IS NULL) IS DISTINCT FROM (NEW.out_of_scope_kind IS NULL))
    EXECUTE FUNCTION dash_mark_asset_update();

COMMENT ON COLUMN assets.out_of_scope_kind IS
    'Why the asset is out of scope (not_ours, retired, do_not_scan, archived); NULL when it is not. Derived by the scope effects reconciler. Hides work, never authorizes a scan.';
COMMENT ON COLUMN findings.asset_out_of_scope IS
    'Copy of assets.out_of_scope_kind IS NOT NULL for the finding''s asset.';
COMMENT ON COLUMN exposure_events.asset_out_of_scope IS
    'Copy of assets.out_of_scope_kind IS NOT NULL for the exposure''s asset.';
DROP FUNCTION IF EXISTS out_of_scope_hides(text);
