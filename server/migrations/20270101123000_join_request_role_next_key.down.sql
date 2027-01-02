-- lock-ok(dml): join requests are few (at most five per person per day, purged
-- after they close), and only those holding the key change.
-- The same role under the key the previous release reads.
UPDATE organization_join_requests SET requested_role = 'fixer' WHERE requested_role = 'remediator';
UPDATE organization_join_requests SET decided_role = 'fixer' WHERE decided_role = 'remediator';
ALTER TABLE organization_join_requests DROP CONSTRAINT IF EXISTS chk_join_requests_role,
    ADD CONSTRAINT chk_join_requests_role
        CHECK (requested_role IN ('viewer', 'fixer', 'member')
            AND (decided_role IS NULL OR decided_role IN ('viewer', 'fixer', 'member'))) NOT VALID;
