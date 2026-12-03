-- Removes the dast_same_check links and dast_check keys.

-- The old constraints are re-added NOT VALID: they are enforced for new
-- writes at once, and a down must not hold the lock through a table scan.
DELETE FROM finding_issue_links WHERE rule = 'dast_same_check';
DELETE FROM finding_link_keys WHERE kind = 'dast_check';

ALTER TABLE finding_issue_links DROP CONSTRAINT IF EXISTS chk_finding_issue_links_rule;
ALTER TABLE finding_issue_links ADD CONSTRAINT chk_finding_issue_links_rule
    CHECK (rule IN ('sast_overlap', 'secret_value', 'vuln_alias', 'vuln_asset', 'dast_scheme')) NOT VALID;

ALTER TABLE finding_link_keys DROP CONSTRAINT IF EXISTS chk_finding_link_keys_locator;
ALTER TABLE finding_link_keys ADD CONSTRAINT chk_finding_link_keys_locator
    CHECK (locator IS NULL OR (kind IN ('vuln_asset', 'dast_point') AND locator <> '')) NOT VALID;
ALTER TABLE finding_link_keys DROP CONSTRAINT IF EXISTS chk_finding_link_keys_kind;
ALTER TABLE finding_link_keys ADD CONSTRAINT chk_finding_link_keys_kind
    CHECK (kind IN ('sast_cwe', 'secret_value', 'vuln_asset', 'dast_point')) NOT VALID;

-- The facts counted those groups once: rebuild them.
UPDATE dash_fact_status SET rebuild_requested_at = now() WHERE rebuilt_at IS NOT NULL;
