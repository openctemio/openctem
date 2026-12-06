-- Back to the list with 'api' (a superset of the up list, so every row
-- passes; NOT VALID keeps the down free of a table scan as well).
ALTER TABLE findings DROP CONSTRAINT IF EXISTS chk_findings_source;
ALTER TABLE findings ADD CONSTRAINT chk_findings_source
    CHECK (source IN ('sast', 'dast', 'sca', 'secret', 'iac', 'container', 'cspm', 'easm', 'va', 'rasp', 'waf', 'siem', 'manual', 'pentest', 'bug_bounty', 'red_team', 'external', 'threat_intel', 'vendor', 'sarif', 'sca_tool', 'api')) NOT VALID;
