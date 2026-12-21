DROP TRIGGER IF EXISTS trg_assets_threat_alert_queue_delete ON assets;
DROP TRIGGER IF EXISTS trg_assets_threat_alert_queue ON assets;
DROP FUNCTION IF EXISTS threat_alert_queue_for_asset();
DROP TRIGGER IF EXISTS trg_findings_threat_alert_queue_insert ON findings;
DROP TRIGGER IF EXISTS trg_findings_threat_alert_queue ON findings;
DROP FUNCTION IF EXISTS threat_alert_queue_from_finding_insert();
DROP FUNCTION IF EXISTS threat_alert_queue_from_finding_update();
ALTER TABLE threat_alert_tenant_state DROP COLUMN IF EXISTS reconciled_at;
