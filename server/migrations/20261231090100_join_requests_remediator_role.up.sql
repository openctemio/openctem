-- A join request may carry the roles a verified domain may give, so it takes
-- "fixer" (Remediator) too. Validated by the next migration, without blocking
-- writes.
ALTER TABLE organization_join_requests
    DROP CONSTRAINT IF EXISTS chk_join_requests_role,
    ADD CONSTRAINT chk_join_requests_role
        CHECK (requested_role IN ('viewer', 'fixer', 'member')
            AND (decided_role IS NULL OR decided_role IN ('viewer', 'fixer', 'member'))) NOT VALID;
