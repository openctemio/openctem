-- suppression_rules_single_tier (down)
--
-- Restores the narrower check, NOT VALID: rules decided alone (0 required)
-- stay as they are; only new or changed rows are held to 1 or 2.
ALTER TABLE suppression_rules DROP CONSTRAINT IF EXISTS chk_suppression_rules_required;
ALTER TABLE suppression_rules ADD CONSTRAINT chk_suppression_rules_required
    CHECK (required_approvals IS NULL OR required_approvals BETWEEN 1 AND 2) NOT VALID;
