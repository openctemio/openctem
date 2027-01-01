-- Which handwritten findings (pentest, bug bounty, red team) show their
-- description to every reader as it is stored. A search looks into those only:
-- a match in the others would tell that a hidden value is there
-- (docs/architecture/finding-evidence.md, pkg/pentesttext).
--
-- The digest covers the text that was checked. No row, or a digest of another
-- text, means "not checked": the description is not searched. The rows of
-- existing findings are filled by the finding-text-checks controller, so the
-- migration writes no row and takes no lock on findings beyond the foreign key.
CREATE TABLE IF NOT EXISTS finding_text_checks (
    finding_id   uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    digest       text NOT NULL,
    hides_values boolean NOT NULL,
    checked_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_finding_text_checks_finding FOREIGN KEY (finding_id, tenant_id)
        REFERENCES findings (id, tenant_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_finding_text_checks_tenant ON finding_text_checks (tenant_id);

COMMENT ON TABLE finding_text_checks IS
    'Whether the description of a handwritten finding has a hidden value. No row or another digest = not checked, not searched.';

-- Whether the text of a finding was checked as it is now and hides nothing.
-- The search asks this for a handwritten finding whose description matches.
-- p_rules is textCheckRules, and the digest is the one of TextDigestSQL
-- (pkg/domain/vulnerability/handwritten.go): change both together.
--
-- A plpgsql function on purpose, not an EXISTS in the query or a SQL function
-- (which becomes one): the planner prices a subquery for every row it reads,
-- although scanner findings never reach it. That took the parallel plan away
-- from every search and compiled the query first, three times as slow. COST 1
-- says the same thing: do not plan the search around this call. It takes the
-- id and not the text, since a query that names metadata unpacks every row up
-- to that column.
CREATE OR REPLACE FUNCTION finding_text_is_open(p_tenant uuid, p_finding uuid, p_rules text) RETURNS boolean
    LANGUAGE plpgsql STABLE PARALLEL SAFE COST 1
    AS $$
BEGIN
    RETURN EXISTS (
        SELECT 1
        FROM public.finding_text_checks c
        JOIN public.findings f ON f.id = c.finding_id AND f.tenant_id = c.tenant_id
        WHERE c.finding_id = p_finding AND c.tenant_id = p_tenant AND NOT c.hides_values
          AND c.digest = encode(sha256(convert_to(p_rules || jsonb_build_array(f.description, f.message,
              f.metadata->'poc_code', f.metadata->'steps_to_reproduce', f.metadata->'business_impact',
              f.metadata->'technical_impact', f.metadata->'remediation_guidance', f.metadata->'pentest')::text, 'UTF8')), 'hex'));
END;
$$;
