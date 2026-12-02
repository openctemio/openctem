-- Rows with the two reasons are review flags only (the decision itself is on
-- the finding and its timeline); they cannot stay under the narrower CHECK.
DELETE FROM finding_decision_reviews WHERE reason IN ('material_change', 'proof_contradicts');
ALTER TABLE finding_decision_reviews DROP CONSTRAINT IF EXISTS chk_finding_decision_reviews_reason;
ALTER TABLE finding_decision_reviews ADD CONSTRAINT chk_finding_decision_reviews_reason
    CHECK (reason IN ('taint_source_changed', 'ioc_match', 'material_change_single_person', 'second_look_sample',
                      'acceptance_exceeds_cap', 'material_change_accepted')) NOT VALID;
ALTER TABLE finding_decision_reviews VALIDATE CONSTRAINT chk_finding_decision_reviews_reason;
