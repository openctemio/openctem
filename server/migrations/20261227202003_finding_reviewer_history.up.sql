-- Timeline entries for the reviewer of a finding, and the bulk change that sets
-- many. The list of entry types is read back from the constraint, so types other
-- migrations added stay.
--
-- Live impact: the constraint is added again NOT VALID (no scan under the lock);
-- the next migration validates it. operations is small.
SET LOCAL lock_timeout = '2s';

DO $$
DECLARE
    vals text[];
    names text[] := ARRAY['reviewer_set', 'reviewer_cleared'];
BEGIN
    SELECT array_agg(DISTINCT m[1]) INTO vals
    FROM pg_constraint c, regexp_matches(pg_get_constraintdef(c.oid), '''([a-z0-9_]+)''', 'g') AS m
    WHERE c.conname = 'chk_activity_type' AND c.conrelid = 'finding_activities'::regclass;
    IF vals IS NOT NULL THEN
        ALTER TABLE finding_activities DROP CONSTRAINT chk_activity_type;
        EXECUTE format('ALTER TABLE finding_activities ADD CONSTRAINT chk_activity_type CHECK (activity_type IN (%s)) NOT VALID',
            (SELECT string_agg(DISTINCT quote_literal(v), ', ') FROM unnest(vals || names) AS v));
    END IF;
END;
$$;

ALTER TABLE operations DROP CONSTRAINT IF EXISTS chk_operations_kind;
ALTER TABLE operations ADD CONSTRAINT chk_operations_kind
    CHECK (kind IN ('findings_bulk_status', 'findings_bulk_assign', 'findings_bulk_reviewer'));
