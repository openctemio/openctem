-- Two new review reasons for decided findings
-- (server/docs/architecture/finding-status-lifecycle.md, "Proof reopens a
-- false positive"):
--   material_change    a false positive two people approved whose finding
--                      became riskier (severity, priority, KEV, EPSS,
--                      exposure); the decision stands until a person acts;
--   proof_contradicts  proof (a reproduced re-check or exploit validation, a
--                      live secret) contradicts a false positive and the
--                      organization chose to flag rather than reopen.
--
-- Live impact: the CHECK is re-added NOT VALID (catalog change, no scan); the
-- next migration validates it without blocking writes. No data change.

ALTER TABLE finding_decision_reviews DROP CONSTRAINT IF EXISTS chk_finding_decision_reviews_reason;
ALTER TABLE finding_decision_reviews ADD CONSTRAINT chk_finding_decision_reviews_reason
    CHECK (reason IN ('taint_source_changed', 'ioc_match', 'material_change_single_person', 'second_look_sample',
                      'acceptance_exceeds_cap', 'material_change_accepted', 'material_change', 'proof_contradicts')) NOT VALID;
