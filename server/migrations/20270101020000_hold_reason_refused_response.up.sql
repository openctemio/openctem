-- expand-contract-ok: the CHECK is replaced by a wider one; every value the old release writes still passes
-- A finding whose every stored answer refused the request is held with the
-- reason refused_response (docs/architecture/held-findings.md).
ALTER TABLE findings DROP CONSTRAINT IF EXISTS chk_findings_hold_reasons;
ALTER TABLE findings ADD CONSTRAINT chk_findings_hold_reasons CHECK (
    hold_reasons <@ ARRAY['edge_block_page', 'throttled_response', 'soft_404', 'target_throttled', 'timing_based', 'oob_weak', 'refused_response']::text[]
    AND cardinality(hold_reasons) <= 7
    AND (verification_state = 'held' OR cardinality(hold_reasons) = 0)
) NOT VALID;
COMMENT ON COLUMN findings.hold_reasons IS
    'Codes behind a hold: edge_block_page, throttled_response, soft_404, target_throttled, timing_based, oob_weak, refused_response. Empty unless verification_state = held.';
