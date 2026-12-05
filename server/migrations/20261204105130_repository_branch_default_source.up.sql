-- Who made a branch its repository's default branch: an administrator
-- ('admin', the branch API; never replaced automatically), a code host import
-- ('provider'), the organization's code host connection ('connection',
-- GitLab's default_branch read at a CI exchange) or a scan report or CI run
-- ('inferred'). NULL on a non-default branch, and on a default set before
-- this column existed (treated as replaceable, like 'inferred'). Additive:
-- nullable, no backfill, no rewrite.
ALTER TABLE repository_branches ADD COLUMN IF NOT EXISTS default_source varchar(16);

ALTER TABLE repository_branches DROP CONSTRAINT IF EXISTS chk_repo_branch_default_source;
ALTER TABLE repository_branches ADD CONSTRAINT chk_repo_branch_default_source
    CHECK (default_source IS NULL OR default_source IN ('admin', 'provider', 'connection', 'inferred')) NOT VALID;

COMMENT ON COLUMN repository_branches.default_source IS
    'Who made the branch the default: admin, provider, connection or inferred; NULL when not the default or unknown (set before the column existed)';
