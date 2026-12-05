ALTER TABLE repository_branches DROP CONSTRAINT IF EXISTS chk_repo_branch_default_source;
ALTER TABLE repository_branches DROP COLUMN IF EXISTS default_source;
