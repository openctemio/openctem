-- Which reasons for being out of scope hide an asset, its findings and its
-- exposures: one function, asked by the triggers below, by the reconciler that
-- corrects the stored copies, and by every list and figure of assets.
--
-- not_ours, retired and archived hide. do_not_scan does not: the asset is the
-- organization's own, its findings are real work and stay in view, with a label.
--
-- No rows change here. Copies that say "hidden" because of do_not_scan are
-- corrected by the reconciler's next pass, and the state of every organization
-- says "being applied" until then. To change the rule again, a new migration
-- replaces this function's body and clears applied_at as below, nothing else.
--
-- Plain SQL, so PostgreSQL puts its body into the query and the planner sees
-- the column. NEVER use it in an index, a constraint or a generated column:
-- those keep the old answer when the body changes (TestOutOfScopeRuleIsLive_DB).
-- Design: docs/architecture/out-of-scope.md.
CREATE OR REPLACE FUNCTION out_of_scope_hides(kind text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE PARALLEL SAFE
AS $$
    SELECT kind IS NOT NULL AND kind <> 'do_not_scan'
$$;

COMMENT ON FUNCTION out_of_scope_hides(text) IS
    'Whether assets.out_of_scope_kind hides (not_ours, retired, archived; not do_not_scan) the asset, its findings and its exposures from default views and figures. The only place that decides it; never in an index, constraint or generated column.';
COMMENT ON COLUMN assets.out_of_scope_kind IS
    'Why the asset is out of scope (not_ours, retired, archived, do_not_scan); NULL when it is not. out_of_scope_hides() says which reasons hide. Derived by the scope effects reconciler; never authorizes a scan.';
COMMENT ON COLUMN findings.asset_out_of_scope IS
    'Copy of out_of_scope_hides(assets.out_of_scope_kind) for the finding''s asset.';
COMMENT ON COLUMN exposure_events.asset_out_of_scope IS
    'Copy of out_of_scope_hides(assets.out_of_scope_kind) for the exposure''s asset.';

-- As before, but asking the function.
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
    WHERE out_of_scope_hides(a.out_of_scope_kind);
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
        WHERE a.id = NEW.asset_id AND a.tenant_id = NEW.tenant_id AND out_of_scope_hides(a.out_of_scope_kind));
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_assets_dash_out_of_scope
    AFTER UPDATE OF out_of_scope_kind ON assets
    FOR EACH ROW WHEN (out_of_scope_hides(OLD.out_of_scope_kind) IS DISTINCT FROM out_of_scope_hides(NEW.out_of_scope_kind))
    EXECUTE FUNCTION dash_mark_asset_update();

-- The last pass applied the old rule.
-- lock-ok(dml): scope_effect_state holds one small row per organization.
UPDATE scope_effect_state SET applied_at = NULL;
