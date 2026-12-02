-- Re-seen after a decision (server/docs/architecture/deduplication.md, "Seen
-- again after a decision"): how many times a decided finding (false
-- positive, accepted risk, duplicate) was sighted again since the decision,
-- and when last. The sighting statements count it (ingest); entering a
-- decided status starts the count again.
--
-- Live impact: two columns, the integer one with a constant default (catalog
-- change only, no table rewrite, no scan); a row trigger that only sets the
-- two columns when the status changes into a decided one. No backfill:
-- existing decided findings start at 0 (sightings before this migration are
-- not known per decision).

ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS decision_seen_count integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS decision_last_seen_at timestamptz;

ALTER TABLE findings DROP CONSTRAINT IF EXISTS chk_findings_decision_seen_count;
ALTER TABLE findings ADD CONSTRAINT chk_findings_decision_seen_count CHECK (decision_seen_count >= 0) NOT VALID;

COMMENT ON COLUMN findings.decision_seen_count IS
    'Sightings since the finding entered its decided status (false_positive, accepted, duplicate); 0 when open';
COMMENT ON COLUMN findings.decision_last_seen_at IS
    'Last sighting since the finding entered its decided status; NULL when none';

CREATE OR REPLACE FUNCTION reset_finding_decision_sightings() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status IN ('false_positive', 'accepted', 'duplicate')
       AND NEW.status IS DISTINCT FROM OLD.status THEN
        NEW.decision_seen_count := 0;
        NEW.decision_last_seen_at := NULL;
    END IF;
    RETURN NEW;
END;
$$;

COMMENT ON FUNCTION reset_finding_decision_sightings() IS
    'BEFORE UPDATE OF status on findings: a new decision starts its re-seen count at 0';

DROP TRIGGER IF EXISTS trg_findings_reset_decision_sightings ON findings;
CREATE TRIGGER trg_findings_reset_decision_sightings
    BEFORE UPDATE OF status ON findings
    FOR EACH ROW
    WHEN (NEW.status IS DISTINCT FROM OLD.status)
    EXECUTE FUNCTION reset_finding_decision_sightings();
