-- lock-ok(dml): only proposals withdrawn for that reason
-- A withdrawn proposal stays withdrawn; the older reason list has no word for
-- the branch, so it reads as a changed finding.
UPDATE finding_closure_proposals SET reason = 'status_changed' WHERE reason = 'not_default_branch';
ALTER TABLE finding_closure_proposals DROP CONSTRAINT IF EXISTS chk_finding_closure_proposals_reason;
-- lock-ok(constraint): at most one pending row per finding, the check takes milliseconds
ALTER TABLE finding_closure_proposals ADD CONSTRAINT chk_finding_closure_proposals_reason
    CHECK (reason IN ('', 'still_present_manual_check', 'scan_not_trustworthy', 'wrong_asset', 'other',
                      'seen_again', 'status_changed'));
