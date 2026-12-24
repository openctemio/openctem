-- The older API knows no stopped operation: it reads as failed, with its error.
UPDATE operations SET status = 'failed' WHERE status = 'stopped';
ALTER TABLE operations DROP CONSTRAINT IF EXISTS chk_operations_status;
ALTER TABLE operations ADD CONSTRAINT chk_operations_status
    CHECK (status IN ('running', 'succeeded', 'failed', 'interrupted'));
