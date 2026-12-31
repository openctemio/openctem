-- The check of a dependency link looked both packages up by id, organization
-- and asset at once. For an asset that is new to the planner's statistics the
-- index on (tenant_id, asset_id) looked just as good as the primary key, so
-- every link could read every package of the asset, and an SBOM import was slow
-- or fast depending on when the table was last analyzed. Look each package up
-- by its primary key, then compare.
-- What is refused does not change.
CREATE OR REPLACE FUNCTION asset_software_edges_scope_check() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    link_id     UUID;
    link_tenant UUID;
    link_asset  UUID;
BEGIN
    FOREACH link_id IN ARRAY ARRAY[NEW.parent_id, NEW.child_id] LOOP
        SELECT tenant_id, asset_id INTO link_tenant, link_asset FROM asset_software WHERE id = link_id;
        -- No row leaves both NULL, which is distinct from the edge's own.
        IF link_tenant IS DISTINCT FROM NEW.tenant_id OR link_asset IS DISTINCT FROM NEW.asset_id THEN
            RAISE EXCEPTION 'dependency edge ends must be links of the same tenant and asset' USING ERRCODE = 'check_violation';
        END IF;
    END LOOP;
    RETURN NEW;
END;
$$;
