-- A purge worker claims an organization before it erases anything: status
-- 'purging' (refused to every credential like pending_deletion, and an owner
-- can no longer cancel). The claim is one atomic UPDATE, so a cancel and the
-- purge cannot both win.
--
-- tenants is small. The two checks are swapped in one statement (the new ones
-- added NOT VALID, so no table scan under the lock), then validated.
ALTER TABLE tenants
    DROP CONSTRAINT chk_tenants_status,
    DROP CONSTRAINT chk_tenants_deletion_due,
    ADD CONSTRAINT chk_tenants_status CHECK (status IN ('active', 'suspended', 'pending_deletion', 'purging')) NOT VALID,
    ADD CONSTRAINT chk_tenants_deletion_due CHECK ((status IN ('pending_deletion', 'purging')) = (deletion_due_at IS NOT NULL)) NOT VALID;

ALTER TABLE tenants VALIDATE CONSTRAINT chk_tenants_status;
ALTER TABLE tenants VALIDATE CONSTRAINT chk_tenants_deletion_due;

DROP INDEX IF EXISTS idx_tenants_deletion_due;
CREATE INDEX idx_tenants_deletion_due ON tenants (deletion_due_at) WHERE status IN ('pending_deletion', 'purging');
