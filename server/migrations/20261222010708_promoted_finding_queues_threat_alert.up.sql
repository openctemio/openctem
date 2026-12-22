-- A finding that reaches a counting branch queues its emerging-threat alert
-- (docs/architecture/branch-only-findings.md, emerging-threat-alerts.md
-- "Keeping alerts current"). Alerts leave branch-only findings out, so the
-- moment a finding starts to count is when its CVE must be planned, also when
-- the organization has no alert for it yet: the public event may be older
-- than the merge. The planner still opens an alert only inside its active
-- window.
--
-- Live impact: replaces one trigger function (catalog change only). The
-- update trigger compares one more column of the rows it already reads. No
-- data is changed.

CREATE OR REPLACE FUNCTION threat_alert_queue_from_finding_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO threat_alert_queue (tenant_id, vuln_id)
    WITH c AS MATERIALIZED (
        SELECT n.tenant_id, n.id, n.asset_id, n.cve_id,
               (o.branch_only AND NOT n.branch_only) AS promoted
          FROM new_rows n JOIN old_rows o ON o.id = n.id
         WHERE n.status IS DISTINCT FROM o.status
            OR (o.branch_only AND NOT n.branch_only))
    SELECT k.tenant_id, k.vuln_id FROM (
        SELECT ta.tenant_id, ta.vuln_id
          FROM c JOIN threat_alerts ta ON ta.tenant_id = c.tenant_id AND ta.vuln_id = c.cve_id
        UNION
        SELECT ta.tenant_id, ta.vuln_id
          FROM c
          JOIN threat_alert_assets taa ON taa.tenant_id = c.tenant_id AND taa.asset_id = c.asset_id AND taa.finding_id = c.id
          JOIN threat_alerts ta ON ta.tenant_id = taa.tenant_id AND ta.id = taa.alert_id
        UNION
        SELECT c.tenant_id, c.cve_id FROM c WHERE c.promoted AND c.cve_id IS NOT NULL
    ) k
     ORDER BY k.tenant_id, k.vuln_id
    ON CONFLICT (tenant_id, vuln_id) DO NOTHING;
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION threat_alert_queue_from_finding_update() IS
    'Statement trigger on findings updates: for findings whose status changed or that stopped being branch-only, queue the organization''s emerging-threat alert of the CVE and the alerts holding the finding for a re-plan; a finding that stopped being branch-only queues its CVE even without an alert';
