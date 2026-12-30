-- The page offers Remediator when people join by their domain and when a
-- request is approved, but the check of the request table knew only viewer and
-- member. It accepts the role's present key and its coming one, so renaming the
-- key later does not touch this table's check. The next migration validates it.
ALTER TABLE organization_join_requests DROP CONSTRAINT IF EXISTS chk_join_requests_role,
    ADD CONSTRAINT chk_join_requests_role
        CHECK (requested_role IN ('viewer', 'fixer', 'remediator', 'member')
            AND (decided_role IS NULL OR decided_role IN ('viewer', 'fixer', 'remediator', 'member'))) NOT VALID;
