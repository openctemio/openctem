-- Validates the CHECK the previous migration widened. Every existing row passed
-- the narrower check, so this only reads (share-update-exclusive lock).
ALTER TABLE organization_join_requests VALIDATE CONSTRAINT chk_join_requests_role;
