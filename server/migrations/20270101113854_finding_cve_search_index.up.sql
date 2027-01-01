-- Finding work by a part of a CVE id (the remediation list searches by place).
--
-- CONCURRENTLY keeps the table writable while it builds; it cannot run in a
-- transaction, so this file holds exactly one statement.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_findings_cve_id_trgm
    ON findings USING gin (cve_id gin_trgm_ops);
