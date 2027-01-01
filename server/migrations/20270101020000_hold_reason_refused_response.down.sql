-- A hold for the dropped reason alone ends: the older release does not know it.
UPDATE findings SET verification_state = 'unchecked', hold_reasons = '{}'
WHERE hold_reasons = ARRAY['refused_response']::text[];
UPDATE findings SET hold_reasons = array_remove(hold_reasons, 'refused_response')
WHERE 'refused_response' = ANY(hold_reasons);
ALTER TABLE findings DROP CONSTRAINT IF EXISTS chk_findings_hold_reasons;
ALTER TABLE findings ADD CONSTRAINT chk_findings_hold_reasons CHECK (
    hold_reasons <@ ARRAY['edge_block_page', 'throttled_response', 'soft_404', 'target_throttled', 'timing_based', 'oob_weak']::text[]
    AND cardinality(hold_reasons) <= 6
    AND (verification_state = 'held' OR cardinality(hold_reasons) = 0)
) NOT VALID;
