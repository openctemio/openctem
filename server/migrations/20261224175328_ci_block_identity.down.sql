-- ci_block_identity (down): blocks match by path only again. The project ids
-- filled in stay (the column existed before and older code ignores them).
ALTER TABLE ci_trust_new_repositories
    DROP COLUMN IF EXISTS seen_as,
    DROP COLUMN IF EXISTS known_namespace_ids,
    DROP COLUMN IF EXISTS known_project_ids;
