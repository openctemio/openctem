DROP TRIGGER IF EXISTS trg_findings_reset_decision_sightings ON findings;
DROP FUNCTION IF EXISTS reset_finding_decision_sightings();
ALTER TABLE findings DROP CONSTRAINT IF EXISTS chk_findings_decision_seen_count;
ALTER TABLE findings
    DROP COLUMN IF EXISTS decision_last_seen_at,
    DROP COLUMN IF EXISTS decision_seen_count;
