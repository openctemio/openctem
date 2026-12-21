-- Two person-owned finding sources: 'audit' (an internal or external audit)
-- and 'incident' (the follow-up of a security incident). A person files both,
-- so no scan, coverage claim, source retirement or statement closes them
-- (vulnerability.PersonOwnedSourcesSQL).
--
-- Additive only, no data change: the new list is a superset of the previous
-- one, and NOT VALID means rows already stored are not re-checked (no table
-- scan, a short lock only); new and updated rows are. The previous constraint
-- was NOT VALID as well: its validation waits until no legacy 'api' row is
-- left (20261206140436_findings_source_no_channel). Validating here could
-- fail on such a row, so validation stays with that follow-up.
ALTER TABLE findings DROP CONSTRAINT IF EXISTS chk_findings_source;
ALTER TABLE findings ADD CONSTRAINT chk_findings_source
    CHECK (source IN ('sast', 'dast', 'sca', 'secret', 'iac', 'container', 'cspm', 'easm', 'va', 'rasp', 'waf', 'siem', 'manual', 'pentest', 'bug_bounty', 'red_team', 'audit', 'incident', 'external', 'threat_intel', 'vendor', 'sarif', 'sca_tool')) NOT VALID;

-- The source catalog lists every code findings.source takes.
INSERT INTO finding_sources (category_id, code, name, description, icon, color, display_order, is_system, is_active)
SELECT c.id, v.code, v.name, v.description, v.icon, v.color, v.display_order, true, true
FROM (VALUES
    ('audit', 'Audit', 'Reported by an internal or external audit', 'clipboard-check', 'blue', 22),
    ('incident', 'Incident', 'Follow-up of a security incident', 'siren', 'red', 23)
) AS v(code, name, description, icon, color, display_order)
LEFT JOIN finding_source_categories c ON c.code = 'manual'
ON CONFLICT (code) DO NOTHING;
