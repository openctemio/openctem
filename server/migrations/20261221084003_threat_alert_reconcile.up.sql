-- Emerging-threat alerts stay current (docs/rfcs/RFC-117-emerging-threat-alerts.md,
-- "Keeping alerts current"): an alert is re-planned when a finding of its
-- vulnerability or of one of its hosts changes status, when one of its
-- hosts changes status (archived, restored) or is deleted, and at least
-- every six hours for every open alert (reconciled_at, per organization).
--
-- Live impact: one nullable column on threat_alert_tenant_state (catalog
-- change only). Three row triggers. The findings trigger runs only when a
-- row with a CVE is inserted or its status changes (the WHEN clause is
-- evaluated without calling the function otherwise); it does two index
-- lookups (uq_threat_alerts_vuln, idx_threat_alert_assets_asset) and
-- inserts at most a few queue rows with ON CONFLICT DO NOTHING. The assets
-- triggers run on a status change or a delete and do one index lookup. No
-- backfill: the planner's periodic re-plan covers the alerts open today.

ALTER TABLE threat_alert_tenant_state ADD COLUMN IF NOT EXISTS reconciled_at TIMESTAMPTZ;
COMMENT ON COLUMN threat_alert_tenant_state.reconciled_at IS
    'When the planner last queued every open alert of the organization for a re-plan (NULL: never)';

CREATE OR REPLACE FUNCTION threat_alert_queue_for_finding() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO threat_alert_queue (tenant_id, vuln_id)
    SELECT ta.tenant_id, ta.vuln_id FROM threat_alerts ta
     WHERE ta.tenant_id = NEW.tenant_id AND ta.vuln_id = NEW.cve_id
    UNION
    SELECT ta.tenant_id, ta.vuln_id FROM threat_alert_assets taa
      JOIN threat_alerts ta ON ta.tenant_id = taa.tenant_id AND ta.id = taa.alert_id
     WHERE taa.tenant_id = NEW.tenant_id AND taa.asset_id = NEW.asset_id AND taa.finding_id = NEW.id
    ON CONFLICT (tenant_id, vuln_id) DO NOTHING;
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION threat_alert_queue_for_finding() IS
    'AFTER INSERT or status change on findings: queue the organization''s emerging-threat alert of the finding''s CVE, and the alerts holding the finding, for a re-plan';

DROP TRIGGER IF EXISTS trg_findings_threat_alert_queue ON findings;
CREATE TRIGGER trg_findings_threat_alert_queue
    AFTER UPDATE OF status ON findings
    FOR EACH ROW
    WHEN (NEW.status IS DISTINCT FROM OLD.status AND NEW.cve_id IS NOT NULL)
    EXECUTE FUNCTION threat_alert_queue_for_finding();

DROP TRIGGER IF EXISTS trg_findings_threat_alert_queue_insert ON findings;
CREATE TRIGGER trg_findings_threat_alert_queue_insert
    AFTER INSERT ON findings
    FOR EACH ROW
    WHEN (NEW.cve_id IS NOT NULL)
    EXECUTE FUNCTION threat_alert_queue_for_finding();

CREATE OR REPLACE FUNCTION threat_alert_queue_for_asset() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO threat_alert_queue (tenant_id, vuln_id)
    SELECT ta.tenant_id, ta.vuln_id FROM threat_alert_assets taa
      JOIN threat_alerts ta ON ta.tenant_id = taa.tenant_id AND ta.id = taa.alert_id
     WHERE taa.tenant_id = OLD.tenant_id AND taa.asset_id = OLD.id
    ON CONFLICT (tenant_id, vuln_id) DO NOTHING;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION threat_alert_queue_for_asset() IS
    'Status change (AFTER) or delete (BEFORE, while the alert rows still exist) on assets: queue the emerging-threat alerts holding the asset for a re-plan';

DROP TRIGGER IF EXISTS trg_assets_threat_alert_queue ON assets;
CREATE TRIGGER trg_assets_threat_alert_queue
    AFTER UPDATE OF status ON assets
    FOR EACH ROW
    WHEN (NEW.status IS DISTINCT FROM OLD.status)
    EXECUTE FUNCTION threat_alert_queue_for_asset();

DROP TRIGGER IF EXISTS trg_assets_threat_alert_queue_delete ON assets;
CREATE TRIGGER trg_assets_threat_alert_queue_delete
    BEFORE DELETE ON assets
    FOR EACH ROW
    EXECUTE FUNCTION threat_alert_queue_for_asset();
