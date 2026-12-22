-- The scopes CI records pull requests ("pull/<n>"), merge requests
-- ("merge-requests/<n>", "merge-requests/source/<branch>"), fork events
-- ("fork/...") and tags ("tag:<name>") on never count as exposure
-- (docs/architecture/branch-only-findings.md). While a repository's default
-- branch was not known every one of its branches counted, these scopes too,
-- although none of them can be the default. The repository's own branches
-- still count then, and a missing branch row still counts.
--
-- Live impact: replaces one function (catalog change only). The names are
-- matched only for a branch that is neither the default nor protected, in a
-- repository without a known default. No data is changed: a finding that
-- counts today keeps counting.
CREATE OR REPLACE FUNCTION public.branch_counts_as_exposure(p_branch_id uuid) RETURNS boolean
    LANGUAGE sql STABLE
    AS $$
    SELECT COALESCE((
        SELECT b.is_default OR b.is_protected
            OR (NOT EXISTS (SELECT 1 FROM repository_branches d
                            WHERE d.repository_id = b.repository_id AND d.is_default)
                AND b.name !~ '^(pull/[0-9]+$|merge-requests/([0-9]+$|source/)|fork/|tag:)')
        FROM repository_branches b WHERE b.id = p_branch_id
    ), TRUE)
$$;
