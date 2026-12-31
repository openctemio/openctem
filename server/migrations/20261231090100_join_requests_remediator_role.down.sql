-- lock-ok(dml): join requests are few (at most five per person per day, purged
-- after they close), and only those holding the role change.
-- Requests on the role fall back to viewer (least privilege). A membership
-- already approved is not touched here.
UPDATE organization_join_requests SET requested_role = 'viewer' WHERE requested_role = 'fixer';
UPDATE organization_join_requests SET decided_role = 'viewer' WHERE decided_role = 'fixer';
ALTER TABLE organization_join_requests
    DROP CONSTRAINT IF EXISTS chk_join_requests_role,
    ADD CONSTRAINT chk_join_requests_role
        CHECK (requested_role IN ('viewer', 'member')
            AND (decided_role IS NULL OR decided_role IN ('viewer', 'member'))) NOT VALID;
