-- Who set a finding's classification, and the weaknesses of each source.
--
-- findings.detail_origins: for the CVE, the CVSS score, the CWEs and the OWASP
-- categories, whether a person or a scanner set the value, who and when, and
-- which list entries a person added or removed. A report never replaces what
-- a person set (docs/specs/person-values-survive-scan.md).
--
-- finding_source_records.cwe_ids and .owasp_ids: what each source reported.
-- NULL is not recorded (rows from before), '{}' is a source that reported none.
--
-- Live impact: three nullable columns without a default, so a catalog change
-- only: no table rewrite, no row is read or changed. The locks are brief, and
-- the timeout fails the migration instead of queueing writes behind a busy
-- table.

SET LOCAL lock_timeout = '5s';

ALTER TABLE findings ADD COLUMN IF NOT EXISTS detail_origins jsonb;
ALTER TABLE finding_source_records
    ADD COLUMN IF NOT EXISTS cwe_ids text[],
    ADD COLUMN IF NOT EXISTS owasp_ids text[];

COMMENT ON COLUMN findings.detail_origins IS
    'Who set the classification: one member for each of cve, cvss, cwe and owasp with by (person or scanner), user, at, and the list entries a person added and removed. A detail without a member came from a source or predates the column.';
COMMENT ON COLUMN finding_source_records.cwe_ids IS
    'The CWEs this source reported: its latest non-empty list; {} when it reported none; NULL when not recorded (a row from before the column).';
COMMENT ON COLUMN finding_source_records.owasp_ids IS
    'The OWASP categories this source reported, as cwe_ids.';
