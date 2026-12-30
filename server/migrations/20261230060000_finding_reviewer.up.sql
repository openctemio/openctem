-- The reviewer of a finding: who decides whether it is real and whether the fix
-- holds (docs/specs/reviewer-and-fixer.md). Empty on every existing finding.
--
-- Live impact: three nullable columns without a default change the catalog only,
-- no row is rewritten. The keys are NOT VALID here and checked by the next
-- migration without blocking writes. The limit keeps a wait for the short lock
-- short; a failed try releases everything and the runner tries again.
SET LOCAL lock_timeout = '2s';

ALTER TABLE findings
    ADD COLUMN reviewer_id uuid,
    ADD COLUMN reviewer_at timestamptz,
    ADD COLUMN reviewer_by uuid,
    ADD CONSTRAINT fk_findings_reviewer FOREIGN KEY (reviewer_id) REFERENCES users (id) ON DELETE SET NULL NOT VALID,
    ADD CONSTRAINT fk_findings_reviewer_by FOREIGN KEY (reviewer_by) REFERENCES users (id) ON DELETE SET NULL NOT VALID;

COMMENT ON COLUMN findings.reviewer_id IS
    'Who checks the finding (not who fixes it: assigned_to). Gives no access: no visibility rule reads it. NULL: nobody.';
COMMENT ON COLUMN findings.reviewer_at IS 'Since when reviewer_id has the place.';
COMMENT ON COLUMN findings.reviewer_by IS 'Who put reviewer_id there.';
