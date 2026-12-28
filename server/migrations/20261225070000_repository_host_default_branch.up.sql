-- The default branch the code host names (repository sync, GitLab connection,
-- signed webhook), kept beside the one in use: a default a person chose is
-- never replaced, so the repository page asks when the two differ. NULL: the
-- code host was never asked. Additive: nullable, no default, no backfill.
ALTER TABLE asset_repositories ADD COLUMN IF NOT EXISTS host_default_branch varchar(255);

COMMENT ON COLUMN asset_repositories.host_default_branch IS
    'The default branch the code host named last; NULL when it was never asked. The default in use is the marked row of repository_branches';
