-- The two roles behind "Who can use AI" (docs/specs/ai-access-list.md): roles of
-- one organization, held like any other by a person or through a group, made the
-- first time somebody is given one. Nobody holds one after this migration, and no
-- existing role changes.
-- lock-ok(index): roles holds a handful of rows per organization and the partial index covers no row yet, so the build under the lock is instant.
-- lock-ok(validate): roles holds a handful of rows per organization and the new column is null in all of them, so the check under the lock is instant.
SET LOCAL lock_timeout = '5s';
ALTER TABLE roles ADD COLUMN IF NOT EXISTS ai_level text NULL;
ALTER TABLE roles ADD CONSTRAINT roles_ai_level_shape CHECK (
    ai_level IS NULL
    OR (ai_level IN ('use', 'work') AND tenant_id IS NOT NULL AND NOT is_system
        AND NOT has_full_data_access AND managed_group_id IS NULL)
) NOT VALID;
ALTER TABLE roles VALIDATE CONSTRAINT roles_ai_level_shape;
CREATE UNIQUE INDEX IF NOT EXISTS idx_roles_ai_level ON roles (tenant_id, ai_level) WHERE ai_level IS NOT NULL;
COMMENT ON COLUMN roles.ai_level IS
    'use or work: the holder is on the list of who can use AI. Such a role carries no permission, is no membership by itself, stands in no role list and is changed only through that list.';
