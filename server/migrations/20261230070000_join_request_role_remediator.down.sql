-- NOT VALID: requests already stored with the wider roles stay.
ALTER TABLE organization_join_requests DROP CONSTRAINT IF EXISTS chk_join_requests_role,
    ADD CONSTRAINT chk_join_requests_role
        CHECK (requested_role IN ('viewer', 'member')
            AND (decided_role IS NULL OR decided_role IN ('viewer', 'member'))) NOT VALID;
