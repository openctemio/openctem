-- Who said that a branch is protected: a person ('admin', the branch API), a
-- code host import ('provider') or the signed token of a CI run ('claim').
-- NULL on a mark set before this column existed, and on a branch nobody
-- marked. Only a mark that came from a claim is taken off by a later claim,
-- and it is never a baseline of the CI gate. Additive: nullable, no default,
-- no backfill, no rewrite.
ALTER TABLE repository_branches ADD COLUMN IF NOT EXISTS protected_source varchar(16);

ALTER TABLE repository_branches DROP CONSTRAINT IF EXISTS chk_repo_branch_protected_source;
ALTER TABLE repository_branches ADD CONSTRAINT chk_repo_branch_protected_source
    CHECK (protected_source IS NULL OR protected_source IN ('admin', 'provider', 'claim')) NOT VALID;

COMMENT ON COLUMN repository_branches.protected_source IS
    'Who said whether the branch is protected: admin, provider or claim (a CI token); NULL when unknown (set before the column existed) or never said';
