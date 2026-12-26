-- A person's "Keep open" holds (docs/architecture/finding-verification-plan.md,
-- "Kept open"): until now it only answered the offered closing, and the next
-- run could close the finding again. kept_open_evidence_at is the time of the
-- evidence the person judged; no rule closes the finding until a scan sees it
-- after that time, a person closes it, or takes the choice back.
--
-- Live impact: one nullable column without a default (no rewrite) and one
-- UPDATE of the open findings a person kept open and no scan saw since, at most
-- one row per decision ever made. The person, the time, the reason and the note
-- stay in finding_closure_proposals.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS kept_open_evidence_at TIMESTAMPTZ;

COMMENT ON COLUMN findings.kept_open_evidence_at IS
    'Time of the evidence a person judged when keeping the finding open; no rule closes it until a later sighting';

-- A person who closes the finding ends the choice, so a later reopening starts
-- clean. A closing that only says "no longer ours" (out of scope, source or
-- asset retired) leaves it: when that is undone, the choice holds again.
CREATE OR REPLACE FUNCTION clear_finding_kept_open() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.kept_open_evidence_at := NULL;
    RETURN NEW;
END;
$$;

COMMENT ON FUNCTION clear_finding_kept_open() IS
    'Clears findings.kept_open_evidence_at when the finding is closed';

DROP TRIGGER IF EXISTS trg_findings_clear_kept_open ON findings;
CREATE TRIGGER trg_findings_clear_kept_open
    BEFORE UPDATE OF status ON findings
    FOR EACH ROW
    WHEN (NEW.kept_open_evidence_at IS NOT NULL
        AND NEW.status::text IN ('resolved', 'false_positive', 'accepted')
        AND COALESCE(NEW.closure_reason, '') NOT IN ('out_of_scope', 'obsolete_source', 'obsolete_asset'))
    EXECUTE FUNCTION clear_finding_kept_open();

ALTER TABLE finding_closure_proposals DROP CONSTRAINT IF EXISTS chk_finding_closure_proposals_reason;
ALTER TABLE finding_closure_proposals ADD CONSTRAINT chk_finding_closure_proposals_reason
    CHECK (reason IN ('', 'still_present_manual_check', 'scan_not_trustworthy', 'wrong_asset', 'other',
                      'seen_again', 'status_changed', 'not_default_branch', 'kept_open')) NOT VALID;

-- The latest decision a person made on a finding, when it was "Keep open".
-- lock-ok(dml): only open findings a person kept open
UPDATE findings f
SET kept_open_evidence_at = d.evidence_at
FROM (
    SELECT DISTINCT ON (tenant_id, finding_id) tenant_id, finding_id, state, evidence_at
    FROM finding_closure_proposals
    WHERE state IN ('dismissed', 'confirmed')
    ORDER BY tenant_id, finding_id, decided_at DESC, id
) d
WHERE d.state = 'dismissed'
    AND f.id = d.finding_id AND f.tenant_id = d.tenant_id
    AND f.status IN ('new', 'confirmed', 'in_progress', 'fix_applied')
    AND COALESCE(f.last_seen_at, f.created_at) <= d.evidence_at;

-- What was offered again after that decision is withdrawn.
-- lock-ok(dml): pending proposals of the findings above
UPDATE finding_closure_proposals p
SET state = 'canceled', decided_at = now(), reason = 'kept_open'
FROM findings f
WHERE p.state = 'pending'
    AND f.id = p.finding_id AND f.tenant_id = p.tenant_id
    AND f.kept_open_evidence_at IS NOT NULL;

-- They count as open on the default branch again.
-- lock-ok(dml): at most one branch row per finding above
UPDATE finding_branch_occurrences o
SET status = 'open', resolved_at = NULL, resolved_reason = NULL, updated_at = now()
FROM findings f, repository_branches b
WHERE f.kept_open_evidence_at IS NOT NULL
    AND o.finding_id = f.id AND o.tenant_id = f.tenant_id
    AND b.id = o.branch_id AND b.is_default
    AND o.status = 'auto_fixed' AND o.resolved_reason = 'not_seen_in_scan';
