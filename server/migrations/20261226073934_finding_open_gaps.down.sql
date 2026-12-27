DROP TRIGGER IF EXISTS trg_findings_record_open_gap ON findings;
DROP FUNCTION IF EXISTS record_finding_open_gap();
-- expand-contract-ok: the table is new in this migration and only feeds the daily facts
DROP TABLE IF EXISTS finding_open_gaps;
ALTER TABLE dash_fact_status DROP COLUMN IF EXISTS change_known_since;
