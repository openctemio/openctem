-- approval_batches_single_tier (up)
--
-- A group exception may be decided alone by its requester when the
-- organization's approval levels let every member be (research note 549
-- F22, docs/architecture/remediation-tasks.md): the batch is recorded with
-- tier 'single' and no approval required. The checks are widened only;
-- every existing row satisfies the new ones, which are added NOT VALID (no
-- table scan, no long lock) and enforced for every new or changed row.
ALTER TABLE approval_batches DROP CONSTRAINT IF EXISTS chk_approval_batches_tier;
ALTER TABLE approval_batches ADD CONSTRAINT chk_approval_batches_tier
    CHECK (tier IN ('single', 'peer', 'security', 'dual')) NOT VALID;
ALTER TABLE approval_batches DROP CONSTRAINT IF EXISTS chk_approval_batches_required;
ALTER TABLE approval_batches ADD CONSTRAINT chk_approval_batches_required
    CHECK (required_approvals BETWEEN 0 AND 2) NOT VALID;
