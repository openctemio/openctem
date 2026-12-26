-- The decisions themselves stay in finding_closure_proposals; only their hold
-- on the finding goes.
-- lock-ok(dml): only proposals withdrawn for that reason
UPDATE finding_closure_proposals SET reason = 'status_changed' WHERE reason = 'kept_open';
ALTER TABLE finding_closure_proposals DROP CONSTRAINT IF EXISTS chk_finding_closure_proposals_reason;
ALTER TABLE finding_closure_proposals ADD CONSTRAINT chk_finding_closure_proposals_reason
    CHECK (reason IN ('', 'still_present_manual_check', 'scan_not_trustworthy', 'wrong_asset', 'other',
                      'seen_again', 'status_changed', 'not_default_branch')) NOT VALID;
DROP TRIGGER IF EXISTS trg_findings_clear_kept_open ON findings;
DROP FUNCTION IF EXISTS clear_finding_kept_open();
ALTER TABLE findings DROP COLUMN IF EXISTS kept_open_evidence_at;
