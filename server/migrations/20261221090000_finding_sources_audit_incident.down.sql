-- Back to the list without 'audit' and 'incident'. NOT VALID: a row that
-- already uses one of them stays as it is (no table scan). A catalog row is
-- removed only while no finding uses its code.
ALTER TABLE findings DROP CONSTRAINT IF EXISTS chk_findings_source;
ALTER TABLE findings ADD CONSTRAINT chk_findings_source
    CHECK (source IN ('sast', 'dast', 'sca', 'secret', 'iac', 'container', 'cspm', 'easm', 'va', 'rasp', 'waf', 'siem', 'manual', 'pentest', 'bug_bounty', 'red_team', 'external', 'threat_intel', 'vendor', 'sarif', 'sca_tool')) NOT VALID;

DELETE FROM finding_sources fs
WHERE fs.code IN ('audit', 'incident')
  AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.source = fs.code);
