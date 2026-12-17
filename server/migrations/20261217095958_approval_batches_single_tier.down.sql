-- approval_batches_single_tier (down)
--
-- Restores the narrower checks. Batches decided alone (tier 'single') would
-- violate them, so they are added NOT VALID: existing rows stay as they are
-- and only new or changed rows are held to peer and above.
ALTER TABLE approval_batches DROP CONSTRAINT IF EXISTS chk_approval_batches_tier;
ALTER TABLE approval_batches ADD CONSTRAINT chk_approval_batches_tier
    CHECK (tier IN ('peer', 'security', 'dual')) NOT VALID;
ALTER TABLE approval_batches DROP CONSTRAINT IF EXISTS chk_approval_batches_required;
ALTER TABLE approval_batches ADD CONSTRAINT chk_approval_batches_required
    CHECK (required_approvals BETWEEN 1 AND 2) NOT VALID;
