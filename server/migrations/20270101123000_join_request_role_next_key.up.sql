-- The role Remediator is stored as "fixer" and gets the key "remediator" in a
-- later release. A join request takes both, so that a request written under
-- either key is kept while servers of two releases run. The next migration
-- validates the check.
ALTER TABLE organization_join_requests DROP CONSTRAINT IF EXISTS chk_join_requests_role,
    ADD CONSTRAINT chk_join_requests_role
        CHECK (requested_role IN ('viewer', 'fixer', 'remediator', 'member')
            AND (decided_role IS NULL OR decided_role IN ('viewer', 'fixer', 'remediator', 'member'))) NOT VALID;
