-- An organization claimed for purging goes back to waiting (its due date is
-- kept), because an older API knows no 'purging' status.
UPDATE tenants SET status = 'pending_deletion' WHERE status = 'purging';

DROP INDEX IF EXISTS idx_tenants_deletion_due;
CREATE INDEX idx_tenants_deletion_due ON tenants (deletion_due_at) WHERE status = 'pending_deletion';

ALTER TABLE tenants
    DROP CONSTRAINT chk_tenants_status,
    DROP CONSTRAINT chk_tenants_deletion_due,
    ADD CONSTRAINT chk_tenants_status CHECK (status IN ('active', 'suspended', 'pending_deletion')),
    ADD CONSTRAINT chk_tenants_deletion_due CHECK ((status = 'pending_deletion') = (deletion_due_at IS NOT NULL));
