-- Recreates the two tables (empty) as they were before drop_unused_tables.
-- Their rows are not restored: the pre-upgrade backup has them.

CREATE TABLE IF NOT EXISTS taxonomy_entries (
    namespace   varchar(100) NOT NULL,
    external_id varchar(200) NOT NULL,
    title       varchar(500),
    parent_id   varchar(200),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT taxonomy_entries_pkey PRIMARY KEY (namespace, external_id),
    CONSTRAINT chk_taxonomy_entries_external_id CHECK (external_id <> ''),
    CONSTRAINT chk_taxonomy_entries_namespace CHECK (namespace ~ '^[A-Z][A-Z0-9_]{0,31}(:[A-Za-z0-9][A-Za-z0-9_.-]{0,63})?$')
);

COMMENT ON TABLE taxonomy_entries IS 'Global taxonomy catalog (CWE, CAPEC, OWASP, ...), RFC-044 §5.4.';

CREATE OR REPLACE TRIGGER trigger_taxonomy_entries_updated_at
    BEFORE UPDATE ON taxonomy_entries
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TABLE IF NOT EXISTS vulnerability_report_content_archive (
    vulnerability_id  uuid PRIMARY KEY REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    cve_id            varchar(30) NOT NULL,
    title             varchar(500) NOT NULL,
    description       text,
    severity          varchar(20) NOT NULL,
    cvss_score        numeric(3,1),
    cvss_vector       varchar(200),
    cvss_version      varchar(10),
    aliases           text[],
    reference_urls    jsonb NOT NULL,
    affected_versions jsonb NOT NULL,
    fixed_versions    text[],
    remediation       text,
    published_at      timestamptz,
    modified_at       timestamptz,
    archived_at       timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE vulnerability_report_content_archive IS
    'Tenant-report content removed from global CVE catalog rows by migration catalog_report_stubs; restored by its down migration. No API reads it; dropped by a later contract migration.';
