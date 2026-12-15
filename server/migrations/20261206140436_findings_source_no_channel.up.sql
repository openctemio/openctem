-- findings.source is the technique that found the issue (sast, dast, va, ...),
-- never the channel that reported it (decision 004-finding-provenance). The
-- constraint also allowed 'api', a channel, which the API refuses: a row with
-- it could only come from another writer and read back with no source. The
-- constraint now matches the API's list.
--
-- NOT VALID: rows already stored are not checked or changed (no table scan, a
-- short lock only); new and updated rows are. No data changes. A later
-- migration validates it once no 'api' row is left.
ALTER TABLE findings DROP CONSTRAINT IF EXISTS chk_findings_source;
ALTER TABLE findings ADD CONSTRAINT chk_findings_source
    CHECK (source IN ('sast', 'dast', 'sca', 'secret', 'iac', 'container', 'cspm', 'easm', 'va', 'rasp', 'waf', 'siem', 'manual', 'pentest', 'bug_bounty', 'red_team', 'external', 'threat_intel', 'vendor', 'sarif', 'sca_tool')) NOT VALID;
