-- suppression_rules_single_tier (up)
--
-- A suppression rule follows the organization's false-positive and risk
-- acceptance levels (research note 549 OD-6): under a level that lets its
-- requester decide alone, the rule is stamped tier 'single' with no other
-- approval required. The tier check already allows 'single'; the required
-- approvals check is widened to 0. Every existing row satisfies the new
-- check, added NOT VALID (no table scan, no long lock) and enforced for new
-- and changed rows.
ALTER TABLE suppression_rules DROP CONSTRAINT IF EXISTS chk_suppression_rules_required;
ALTER TABLE suppression_rules ADD CONSTRAINT chk_suppression_rules_required
    CHECK (required_approvals IS NULL OR required_approvals BETWEEN 0 AND 2) NOT VALID;
