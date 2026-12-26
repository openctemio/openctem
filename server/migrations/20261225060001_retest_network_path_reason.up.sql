-- A retest may end inconclusive because it took another network path than the
-- scan that last saw the finding (docs/specs/proxy-pool-destination.md, R17).
--
-- Live impact: the constraint is replaced in one transaction and not checked
-- against the rows here (they all satisfy the narrower one).
ALTER TABLE finding_retests DROP CONSTRAINT IF EXISTS chk_finding_retests_reason_code;
ALTER TABLE finding_retests ADD CONSTRAINT chk_finding_retests_reason_code CHECK (
    reason_code IS NULL OR reason_code IN ('matched', 'not_matched', 'no_endpoint_proof', 'unreachable', 'blocked',
        'auth_changed', 'server_error', 'endpoint_mismatch', 'template_changed', 'no_result', 'error',
        'check_uncalibrated', 'template_not_found', 'excluded_by_policy', 'no_verdict',
        'edge_blocked', 'access_denied', 'matched_elsewhere', 'seen_after_check',
        'version_not_observed', 'version_still_affected', 'version_not_affected', 'network_path')) NOT VALID;
