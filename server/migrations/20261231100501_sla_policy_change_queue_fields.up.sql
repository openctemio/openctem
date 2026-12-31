-- Which SLA policy edits queue a recalculation: the known exploited cap and
-- the practice are compared; the warning threshold and policies that govern no
-- finding (not the default, no asset) no longer queue one.
--
-- Live impact: CREATE OR REPLACE of one statement-trigger function; no table is
-- locked or rewritten.

CREATE OR REPLACE FUNCTION scoring_sla_policies_changed() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    t uuid;
BEGIN
    -- Only a policy that governs findings moves a figure: the tenant's default,
    -- or one attached to an asset.
    IF TG_OP = 'INSERT' THEN
        FOR t IN
            SELECT DISTINCT tenant_id FROM new_rows
            WHERE is_active AND (is_default OR asset_id IS NOT NULL)
        LOOP
            PERFORM scoring_record_tenant_change(t, 'finding_priority', 'sla_policy', 'SLA policy added');
        END LOOP;
    ELSIF TG_OP = 'DELETE' THEN
        FOR t IN
            SELECT DISTINCT tenant_id FROM old_rows
            WHERE is_active AND (is_default OR asset_id IS NOT NULL)
        LOOP
            PERFORM scoring_record_tenant_change(t, 'finding_priority', 'sla_policy', 'SLA policy deleted');
        END LOOP;
    ELSE
        -- The warning threshold and the escalation switch move no deadline.
        FOR t IN
            SELECT DISTINCT n.tenant_id FROM new_rows n JOIN old_rows o ON o.id = n.id
            WHERE ((n.is_active AND (n.is_default OR n.asset_id IS NOT NULL))
                   OR (o.is_active AND (o.is_default OR o.asset_id IS NOT NULL)))
              AND (n.asset_id, n.is_default, n.is_active, n.practice, n.critical_days, n.high_days,
                   n.medium_days, n.low_days, n.info_days, n.p0_days, n.p1_days, n.p2_days,
                   n.p3_days, n.kev_cap_days)
                  IS DISTINCT FROM
                  (o.asset_id, o.is_default, o.is_active, o.practice, o.critical_days, o.high_days,
                   o.medium_days, o.low_days, o.info_days, o.p0_days, o.p1_days, o.p2_days,
                   o.p3_days, o.kev_cap_days)
        LOOP
            PERFORM scoring_record_tenant_change(t, 'finding_priority', 'sla_policy', 'SLA policy changed');
        END LOOP;
    END IF;
    RETURN NULL;
END;
$$;
