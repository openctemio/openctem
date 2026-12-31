-- Restores the function of 002220.

CREATE OR REPLACE FUNCTION scoring_sla_policies_changed() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    t uuid;
BEGIN
    IF TG_OP = 'INSERT' THEN
        FOR t IN SELECT DISTINCT tenant_id FROM new_rows LOOP
            PERFORM scoring_record_tenant_change(t, 'finding_priority', 'sla_policy', 'SLA policy added');
        END LOOP;
    ELSIF TG_OP = 'DELETE' THEN
        FOR t IN SELECT DISTINCT tenant_id FROM old_rows LOOP
            PERFORM scoring_record_tenant_change(t, 'finding_priority', 'sla_policy', 'SLA policy deleted');
        END LOOP;
    ELSE
        FOR t IN
            SELECT DISTINCT n.tenant_id FROM new_rows n JOIN old_rows o ON o.id = n.id
            WHERE (n.asset_id, n.is_default, n.is_active, n.critical_days, n.high_days, n.medium_days,
                   n.low_days, n.info_days, n.p0_days, n.p1_days, n.p2_days, n.p3_days,
                   n.warning_threshold_percent)
                  IS DISTINCT FROM
                  (o.asset_id, o.is_default, o.is_active, o.critical_days, o.high_days, o.medium_days,
                   o.low_days, o.info_days, o.p0_days, o.p1_days, o.p2_days, o.p3_days,
                   o.warning_threshold_percent)
        LOOP
            PERFORM scoring_record_tenant_change(t, 'finding_priority', 'sla_policy', 'SLA policy changed');
        END LOOP;
    END IF;
    RETURN NULL;
END;
$$;
