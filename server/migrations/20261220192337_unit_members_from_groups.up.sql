-- unit_members_from_groups (up)
--
-- An asset group linked to a business unit (asset_groups.business_unit_id)
-- makes its assets members of that unit, as a live view: nothing is copied
-- into business_unit_assets, so removing an asset from the group, unlinking
-- the group or deleting it takes the membership away at once.
--
-- Live impact: one view, trigger functions and triggers only. No table
-- rewrite and no data change here. Finding priority and asset risk pick the
-- new members up through the triggers below on the next change, and through
-- the daily reconcile for links that already exist.

CREATE OR REPLACE VIEW business_unit_members AS
    SELECT bua.tenant_id, bua.business_unit_id, bua.asset_id, 'direct'::text AS via
    FROM business_unit_assets bua
    UNION ALL
    SELECT ag.tenant_id, ag.business_unit_id, agm.asset_id, 'group'::text AS via
    FROM asset_group_members agm
    JOIN asset_groups ag ON ag.id = agm.asset_group_id
    JOIN assets a ON a.id = agm.asset_id AND a.tenant_id = ag.tenant_id
    JOIN business_units bu ON bu.id = ag.business_unit_id AND bu.tenant_id = ag.tenant_id
    WHERE ag.business_unit_id IS NOT NULL;

COMMENT ON VIEW business_unit_members IS
    'Business unit members: direct links (business_unit_assets) and the assets of asset groups linked to the unit. Read with a tenant_id filter.';

-- Queues assets of business-unit-linked groups for finding priority and
-- asset risk. p_assets are (asset_id) rows already limited to such groups.
CREATE OR REPLACE FUNCTION unit_group_members_enqueue(p_tenant uuid, p_assets uuid[]) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    IF p_assets IS NULL OR cardinality(p_assets) = 0 THEN
        RETURN;
    END IF;
    INSERT INTO finding_priority_queue (asset_id, tenant_id, reason)
    SELECT DISTINCT a.id, a.tenant_id, 'asset_change'
    FROM assets a
    WHERE a.tenant_id = p_tenant AND a.id = ANY(p_assets)
    ORDER BY a.id
    ON CONFLICT (asset_id) DO NOTHING;
    INSERT INTO asset_risk_queue (asset_id, tenant_id)
    SELECT DISTINCT a.id, a.tenant_id
    FROM assets a
    WHERE a.tenant_id = p_tenant AND a.id = ANY(p_assets)
    ORDER BY a.id
    ON CONFLICT (asset_id) DO UPDATE SET enqueued_at = EXCLUDED.enqueued_at
        WHERE asset_risk_queue.enqueued_at > EXCLUDED.enqueued_at;
END;
$$;

-- Statement trigger on asset_group_members (changed_rows): members added to
-- or removed from a group that is linked to a business unit.
CREATE OR REPLACE FUNCTION unit_group_members_changed() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT ag.tenant_id, array_agg(DISTINCT c.asset_id) AS assets
        FROM changed_rows c
        JOIN asset_groups ag ON ag.id = c.asset_group_id
        WHERE ag.business_unit_id IS NOT NULL
        GROUP BY ag.tenant_id
    LOOP
        PERFORM unit_group_members_enqueue(r.tenant_id, r.assets);
    END LOOP;
    RETURN NULL;
END;
$$;

-- Row trigger on asset_groups: the group's unit changed, or a linked group is
-- about to be deleted (BEFORE DELETE, while its members still exist).
CREATE OR REPLACE FUNCTION unit_group_link_changed() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    v_group uuid;
    v_tenant uuid;
BEGIN
    IF TG_OP = 'DELETE' THEN
        v_group := OLD.id;
        v_tenant := OLD.tenant_id;
    ELSE
        v_group := NEW.id;
        v_tenant := NEW.tenant_id;
    END IF;
    PERFORM unit_group_members_enqueue(v_tenant,
        ARRAY(SELECT agm.asset_id FROM asset_group_members agm WHERE agm.asset_group_id = v_group));
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_asset_group_members_unit_insert ON asset_group_members;
CREATE TRIGGER trg_asset_group_members_unit_insert
    AFTER INSERT ON asset_group_members
    REFERENCING NEW TABLE AS changed_rows
    FOR EACH STATEMENT EXECUTE FUNCTION unit_group_members_changed();

DROP TRIGGER IF EXISTS trg_asset_group_members_unit_delete ON asset_group_members;
CREATE TRIGGER trg_asset_group_members_unit_delete
    AFTER DELETE ON asset_group_members
    REFERENCING OLD TABLE AS changed_rows
    FOR EACH STATEMENT EXECUTE FUNCTION unit_group_members_changed();

DROP TRIGGER IF EXISTS trg_asset_groups_unit_update ON asset_groups;
CREATE TRIGGER trg_asset_groups_unit_update
    AFTER UPDATE OF business_unit_id ON asset_groups
    FOR EACH ROW
    WHEN (OLD.business_unit_id IS DISTINCT FROM NEW.business_unit_id)
    EXECUTE FUNCTION unit_group_link_changed();

DROP TRIGGER IF EXISTS trg_asset_groups_unit_delete ON asset_groups;
CREATE TRIGGER trg_asset_groups_unit_delete
    BEFORE DELETE ON asset_groups
    FOR EACH ROW
    WHEN (OLD.business_unit_id IS NOT NULL)
    EXECUTE FUNCTION unit_group_link_changed();

-- A unit's criticality or parent changed: queue every member of the tenant's
-- units, group members included (units are few and nest).
CREATE OR REPLACE FUNCTION finding_priority_enqueue_business_unit() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO finding_priority_queue (asset_id, tenant_id, reason)
    SELECT DISTINCT m.asset_id, m.tenant_id, 'asset_change'
    FROM business_unit_members m
    WHERE m.tenant_id = NEW.tenant_id
    ORDER BY m.asset_id
    ON CONFLICT (asset_id) DO NOTHING;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION asset_risk_enqueue_business_unit() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO asset_risk_queue (asset_id, tenant_id)
    SELECT DISTINCT m.asset_id, m.tenant_id
    FROM business_unit_members m
    WHERE m.tenant_id = NEW.tenant_id
    ORDER BY m.asset_id
    ON CONFLICT (asset_id) DO UPDATE SET enqueued_at = EXCLUDED.enqueued_at
        WHERE asset_risk_queue.enqueued_at > EXCLUDED.enqueued_at;
    RETURN NULL;
END;
$$;
