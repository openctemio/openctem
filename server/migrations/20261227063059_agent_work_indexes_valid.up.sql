-- The two new indexes must work before the older one goes: an index that a
-- cut-off build left behind refuses nothing, and two agents could then take one
-- finding.
DO $$
DECLARE
    name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['uq_ai_runs_one_in_flight', 'uq_ai_runs_one_independent'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_index WHERE indexrelid = to_regclass(name) AND indisvalid) THEN
            RAISE EXCEPTION 'the index % is missing or was not built to the end: drop it, build it again, then migrate', name;
        END IF;
    END LOOP;
END;
$$;
