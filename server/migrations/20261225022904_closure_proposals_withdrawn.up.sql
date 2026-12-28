-- "Ready to close" lists the proposals of repository findings from now on
-- (docs/architecture/finding-verification-plan.md, "Ready to close"). They were
-- recorded before but never shown, so an old one may no longer be true: the
-- finding was closed or seen again since, or its branch is not the default one
-- any more. Those are withdrawn with the reason; nothing is removed and no
-- finding changes.
--
-- Live impact: one UPDATE of the pending proposals that are no longer true;
-- the constraint is replaced in one transaction and not checked against the
-- rows here (they all satisfy the narrower one).
ALTER TABLE finding_closure_proposals DROP CONSTRAINT IF EXISTS chk_finding_closure_proposals_reason;
ALTER TABLE finding_closure_proposals ADD CONSTRAINT chk_finding_closure_proposals_reason
    CHECK (reason IN ('', 'still_present_manual_check', 'scan_not_trustworthy', 'wrong_asset', 'other',
                      'seen_again', 'status_changed', 'not_default_branch')) NOT VALID;

-- lock-ok(dml): pending proposals only, at most one per finding; 10,000 of them take well under a second
UPDATE finding_closure_proposals p
SET state = 'canceled', decided_at = now(),
    reason = CASE
        WHEN f.status NOT IN ('new', 'confirmed', 'in_progress', 'fix_applied') THEN 'status_changed'
        WHEN COALESCE(f.last_seen_at, f.created_at) > p.evidence_at THEN 'seen_again'
        ELSE 'not_default_branch' END
FROM findings f
WHERE p.state = 'pending'
    AND f.tenant_id = p.tenant_id AND f.id = p.finding_id
    AND (f.status NOT IN ('new', 'confirmed', 'in_progress', 'fix_applied')
        OR COALESCE(f.last_seen_at, f.created_at) > p.evidence_at
        OR (f.branch_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM repository_branches b
            WHERE b.id = f.branch_id AND b.repository_id = f.asset_id AND b.is_default)));
