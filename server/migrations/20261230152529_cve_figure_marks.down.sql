-- Back to the marks of the dashboard alone. Marks already queued with the
-- new bits are consumed by the refresh without effect.
DROP TRIGGER IF EXISTS trg_finding_remediation_keys_cve_insert ON finding_remediation_keys;
DROP TRIGGER IF EXISTS trg_finding_remediation_keys_cve_delete ON finding_remediation_keys;
DROP TRIGGER IF EXISTS trg_finding_remediation_keys_cve_update ON finding_remediation_keys;
DROP TRIGGER IF EXISTS trg_remediation_task_members_cve_insert ON remediation_task_members;
DROP TRIGGER IF EXISTS trg_remediation_task_members_cve_delete ON remediation_task_members;
DROP TRIGGER IF EXISTS trg_remediation_task_members_cve_update ON remediation_task_members;
DROP FUNCTION IF EXISTS cve_mark_from_link_rows();
DROP FUNCTION IF EXISTS cve_mark_from_key_update();
DROP FUNCTION IF EXISTS cve_mark_from_member_update();
DROP FUNCTION IF EXISTS cve_mark_findings(uuid[]);
DROP VIEW IF EXISTS cve_figure_inputs;
DROP VIEW IF EXISTS dash_figure_inputs;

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
                    resolved_at, last_reopened_at, practice, asset_out_of_scope, verification_state FROM new_rows
             EXCEPT
             SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice, asset_out_of_scope, verification_state FROM old_rows)
            UNION ALL
            (SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice, asset_out_of_scope, verification_state FROM old_rows
             EXCEPT
             SELECT id, tenant_id, asset_id, status, severity, priority_class, sla_status, sla_deadline, source,
                    is_in_kev, is_reachable, first_detected_at, pentest_campaign_id, branch_only, epss_score,
                    resolved_at, last_reopened_at, practice, asset_out_of_scope, verification_state FROM new_rows)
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
COMMENT ON FUNCTION dash_mark_from_finding_update() IS
    'Statement trigger: marks the (tenant, asset), and the previous asset of a moved finding, of findings whose dashboard fact inputs changed.';

DROP TRIGGER IF EXISTS trg_findings_zz_fix_known ON findings;
DROP FUNCTION IF EXISTS findings_set_fix_known();
DROP FUNCTION IF EXISTS finding_row_fix_known(boolean, jsonb, jsonb);
-- expand-contract-ok: the column is derived from two columns that stay
ALTER TABLE findings DROP COLUMN IF EXISTS fix_known;

COMMENT ON TABLE dash_dirty_assets IS
    'Dashboard facts: assets to recompute. reasons bits: 1 findings changed, 2 asset row changed (insert, delete, watched attribute), 4 asset group membership, 8 asset ownership, 16 an open finding crossed an age band, 32 compliance check states changed. asset_id all-zero = findings without an asset. Several rows per asset may exist; the maintainer ORs them.';
