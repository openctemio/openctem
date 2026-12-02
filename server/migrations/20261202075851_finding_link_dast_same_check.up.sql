-- Same-issue links between two templates that test the same thing at the
-- same place (docs/architecture/deduplication.md, "Same issue across
-- tools"): two templates of one same-check family (curated in the template
-- facts content, such as robots-txt and robots-txt-endpoint, which both
-- request /robots.txt) at the same URL template, method and parameter names
-- on the same asset. Each finding keeps its own status and history; the link
-- shows them as one issue, counted once, with no second notification.
--
-- finding_link_keys gains the kind dast_check (hash of asset, family,
-- method, URL template, parameter names) whose locator is a short hash of
-- the template id.
-- finding_issue_links gains the rule dast_same_check. Constraint changes
-- only (no row is written here): the keys are written by ingest and by
-- refingerprint -links, which links the findings already stored.

ALTER TABLE finding_link_keys DROP CONSTRAINT IF EXISTS chk_finding_link_keys_kind;
ALTER TABLE finding_link_keys ADD CONSTRAINT chk_finding_link_keys_kind
    CHECK (kind IN ('sast_cwe', 'secret_value', 'vuln_asset', 'dast_point', 'dast_check')) NOT VALID;
ALTER TABLE finding_link_keys DROP CONSTRAINT IF EXISTS chk_finding_link_keys_locator;
ALTER TABLE finding_link_keys ADD CONSTRAINT chk_finding_link_keys_locator
    CHECK (locator IS NULL OR (kind IN ('vuln_asset', 'dast_point', 'dast_check') AND locator <> '')) NOT VALID;
COMMENT ON COLUMN finding_link_keys.locator IS
    'vuln_asset: where on the asset the finding sits, "port/proto" or "host" (linked when equal or one is host). dast_point: the URL scheme (linked when the schemes differ). dast_check: a short hash of the template id (linked when the templates differ).';

ALTER TABLE finding_issue_links DROP CONSTRAINT IF EXISTS chk_finding_issue_links_rule;
ALTER TABLE finding_issue_links ADD CONSTRAINT chk_finding_issue_links_rule
    CHECK (rule IN ('sast_overlap', 'secret_value', 'vuln_alias', 'vuln_asset', 'dast_scheme', 'dast_same_check')) NOT VALID;

-- The new constraints only widen the old ones: every stored row passes,
-- and the validation takes no lock that blocks writes.
ALTER TABLE finding_link_keys VALIDATE CONSTRAINT chk_finding_link_keys_kind;
ALTER TABLE finding_link_keys VALIDATE CONSTRAINT chk_finding_link_keys_locator;
ALTER TABLE finding_issue_links VALIDATE CONSTRAINT chk_finding_issue_links_rule;
