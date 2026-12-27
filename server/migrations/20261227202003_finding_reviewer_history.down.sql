DELETE FROM finding_activities WHERE activity_type IN ('reviewer_set', 'reviewer_cleared');
DELETE FROM operations WHERE kind = 'findings_bulk_reviewer';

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
            (SELECT string_agg(DISTINCT quote_literal(v), ', ') FROM unnest(vals) AS v WHERE NOT v = ANY (names)));
    END IF;
END;
$$;

ALTER TABLE operations DROP CONSTRAINT IF EXISTS chk_operations_kind;
ALTER TABLE operations ADD CONSTRAINT chk_operations_kind
    CHECK (kind IN ('findings_bulk_status', 'findings_bulk_assign'));
