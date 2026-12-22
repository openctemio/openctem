-- Back to the version of migration threat_alert_reconcile: status changes only.
CREATE OR REPLACE FUNCTION threat_alert_queue_from_finding_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO threat_alert_queue (tenant_id, vuln_id)
    WITH c AS MATERIALIZED (
        SELECT n.tenant_id, n.id, n.asset_id, n.cve_id
          FROM new_rows n JOIN old_rows o ON o.id = n.id
         WHERE n.status IS DISTINCT FROM o.status)
    SELECT k.tenant_id, k.vuln_id FROM (
        SELECT ta.tenant_id, ta.vuln_id
          FROM c JOIN threat_alerts ta ON ta.tenant_id = c.tenant_id AND ta.vuln_id = c.cve_id
        UNION
        SELECT ta.tenant_id, ta.vuln_id
          FROM c
          JOIN threat_alert_assets taa ON taa.tenant_id = c.tenant_id AND taa.asset_id = c.asset_id AND taa.finding_id = c.id
          JOIN threat_alerts ta ON ta.tenant_id = taa.tenant_id AND ta.id = taa.alert_id
    ) k
     ORDER BY k.tenant_id, k.vuln_id
    ON CONFLICT (tenant_id, vuln_id) DO NOTHING;
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION threat_alert_queue_from_finding_update() IS
    'Statement trigger on findings updates: for findings whose status changed, queue the organization''s emerging-threat alert of the CVE and the alerts holding the finding for a re-plan';
