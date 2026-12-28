-- The older API does not know the reason: it reads as no result, with its text.
UPDATE finding_retests SET reason_code = 'no_result' WHERE reason_code = 'network_path';
ALTER TABLE finding_retests DROP CONSTRAINT IF EXISTS chk_finding_retests_reason_code;
ALTER TABLE finding_retests ADD CONSTRAINT chk_finding_retests_reason_code CHECK (
    reason_code IS NULL OR reason_code IN ('matched', 'not_matched', 'no_endpoint_proof', 'unreachable', 'blocked',
        'auth_changed', 'server_error', 'endpoint_mismatch', 'template_changed', 'no_result', 'error',
        'check_uncalibrated', 'template_not_found', 'excluded_by_policy', 'no_verdict',
        'edge_blocked', 'access_denied', 'matched_elsewhere', 'seen_after_check',
        'version_not_observed', 'version_still_affected', 'version_not_affected'));
