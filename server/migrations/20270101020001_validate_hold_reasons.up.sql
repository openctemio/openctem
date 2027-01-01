-- Validate the CHECK the previous migration added NOT VALID, in its own
-- transaction so the scan does not hold an exclusive lock.
ALTER TABLE findings VALIDATE CONSTRAINT chk_findings_hold_reasons;
