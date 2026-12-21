-- unit_members_from_groups (down)

DROP TRIGGER IF EXISTS trg_asset_groups_unit_delete ON asset_groups;
DROP TRIGGER IF EXISTS trg_asset_groups_unit_update ON asset_groups;
DROP TRIGGER IF EXISTS trg_asset_group_members_unit_delete ON asset_group_members;
DROP TRIGGER IF EXISTS trg_asset_group_members_unit_insert ON asset_group_members;
DROP FUNCTION IF EXISTS unit_group_link_changed();
DROP FUNCTION IF EXISTS unit_group_members_changed();
DROP FUNCTION IF EXISTS unit_group_members_enqueue(uuid, uuid[]);

-- The unit triggers queue direct members only, as before.
CREATE OR REPLACE FUNCTION finding_priority_enqueue_business_unit() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO finding_priority_queue (asset_id, tenant_id, reason)
    SELECT DISTINCT bua.asset_id, bua.tenant_id, 'asset_change'
    FROM business_unit_assets bua
    WHERE bua.tenant_id = NEW.tenant_id
    ORDER BY bua.asset_id
    ON CONFLICT (asset_id) DO NOTHING;
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION asset_risk_enqueue_business_unit() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO asset_risk_queue (asset_id, tenant_id)
    SELECT DISTINCT bua.asset_id, bua.tenant_id
    FROM business_unit_assets bua
    WHERE bua.tenant_id = NEW.tenant_id
    ORDER BY bua.asset_id
    ON CONFLICT (asset_id) DO UPDATE SET enqueued_at = EXCLUDED.enqueued_at
        WHERE asset_risk_queue.enqueued_at > EXCLUDED.enqueued_at;
    RETURN NULL;
END;
$$;

DROP VIEW IF EXISTS business_unit_members;
