-- Emerging-threat alerts stay current (docs/rfcs/RFC-117-emerging-threat-alerts.md,
-- "Keeping alerts current"): an alert is re-planned when a finding of its
-- vulnerability or of one of its hosts changes status, when one of its
-- hosts changes status (archived, restored) or is deleted, and at least
-- every six hours for every open alert (reconciled_at, per organization).
--
-- Live impact: one nullable column on threat_alert_tenant_state (catalog
-- change only). Two statement triggers on findings (insert, update) over
-- transition tables, one queue insert per statement; two row triggers on
-- assets (status change, delete), one index lookup each. Measured cost in
-- the pull request. No backfill: the planner's periodic re-plan covers the
-- alerts open today.

ALTER TABLE threat_alert_tenant_state ADD COLUMN IF NOT EXISTS reconciled_at TIMESTAMPTZ;
COMMENT ON COLUMN threat_alert_tenant_state.reconciled_at IS
    'When the planner last queued every open alert of the organization for a re-plan (NULL: never)';

-- Statement triggers over the findings transition tables (findings already
-- carries statement triggers with transition tables, so the rows are
-- captured once per statement anyway): one queue insert per statement,
-- not one function call per row. Keys are inserted in order, like the
-- dashboard triggers, so concurrent statements cannot deadlock on them.
CREATE OR REPLACE FUNCTION threat_alert_queue_from_finding_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO threat_alert_queue (tenant_id, vuln_id)
    SELECT ta.tenant_id, ta.vuln_id
      FROM (SELECT DISTINCT n.tenant_id, n.cve_id FROM new_rows n WHERE n.cve_id IS NOT NULL) c
      JOIN threat_alerts ta ON ta.tenant_id = c.tenant_id AND ta.vuln_id = c.cve_id
     ORDER BY ta.tenant_id, ta.vuln_id
    ON CONFLICT (tenant_id, vuln_id) DO NOTHING;
    RETURN NULL;
END;
$$;
COMMENT ON FUNCTION threat_alert_queue_from_finding_insert() IS
    'Statement trigger on findings inserts: queue the organization''s emerging-threat alert of each new finding''s CVE for a re-plan';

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

DROP TRIGGER IF EXISTS trg_findings_threat_alert_queue_insert ON findings;
CREATE TRIGGER trg_findings_threat_alert_queue_insert
    AFTER INSERT ON findings
    REFERENCING NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION threat_alert_queue_from_finding_insert();

DROP TRIGGER IF EXISTS trg_findings_threat_alert_queue ON findings;
CREATE TRIGGER trg_findings_threat_alert_queue
    AFTER UPDATE ON findings
    REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows
    FOR EACH STATEMENT EXECUTE FUNCTION threat_alert_queue_from_finding_update();

CREATE OR REPLACE FUNCTION threat_alert_queue_for_asset() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO threat_alert_queue (tenant_id, vuln_id)
    SELECT ta.tenant_id, ta.vuln_id FROM threat_alert_assets taa
      JOIN threat_alerts ta ON ta.tenant_id = taa.tenant_id AND ta.id = taa.alert_id
     WHERE taa.tenant_id = OLD.tenant_id AND taa.asset_id = OLD.id
       -- A tenant delete cascades to its assets: its row is already gone, so
       -- queueing would violate the queue's foreign key.
       AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = taa.tenant_id)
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
