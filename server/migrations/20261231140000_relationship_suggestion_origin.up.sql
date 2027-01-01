-- Who made a relationship suggestion: the platform (the generator and graph
-- enrichment), a CI run, or an AI agent. Regenerating replaces only the
-- platform generator's own pending rows. Additive: a constant default, so no
-- table rewrite, and the old server keeps inserting without the column.
ALTER TABLE relationship_suggestions
    ADD COLUMN IF NOT EXISTS origin character varying(10) NOT NULL DEFAULT 'platform';

-- The only rows a CI run made so far carry this reason.
-- lock-ok(dml): a small review queue, and only the rows a CI run made change
UPDATE relationship_suggestions SET origin = 'ci' WHERE reason LIKE 'CI run of %';
