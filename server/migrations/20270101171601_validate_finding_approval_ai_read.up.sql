-- Validate the CHECK the previous migration added NOT VALID, in its own
-- transaction so the scan does not hold an exclusive lock.
ALTER TABLE finding_status_approvals VALIDATE CONSTRAINT finding_status_approvals_ai_read_check;
