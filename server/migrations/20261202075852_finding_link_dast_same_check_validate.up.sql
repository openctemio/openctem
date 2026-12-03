-- Validates the constraints finding_link_dast_same_check added NOT VALID
-- (SHARE UPDATE EXCLUSIVE: reads and writes go on). They only widen the old
-- ones, so every stored row passes.
ALTER TABLE finding_link_keys VALIDATE CONSTRAINT chk_finding_link_keys_kind;
ALTER TABLE finding_link_keys VALIDATE CONSTRAINT chk_finding_link_keys_locator;
ALTER TABLE finding_issue_links VALIDATE CONSTRAINT chk_finding_issue_links_rule;
