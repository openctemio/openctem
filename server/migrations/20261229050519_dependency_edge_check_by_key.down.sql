CREATE OR REPLACE FUNCTION asset_software_edges_scope_check() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF (SELECT count(*) FROM asset_software
         WHERE id IN (NEW.parent_id, NEW.child_id)
           AND tenant_id = NEW.tenant_id AND asset_id = NEW.asset_id) <> 2 THEN
        RAISE EXCEPTION 'dependency edge ends must be links of the same tenant and asset' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
