-- The list of who can use AI goes: an older version does not know it, and would
-- show its roles as ordinary ones.
DELETE FROM group_role_bindings WHERE role_id IN (SELECT id FROM roles WHERE ai_level IS NOT NULL);
DELETE FROM user_roles WHERE role_id IN (SELECT id FROM roles WHERE ai_level IS NOT NULL);
DELETE FROM roles WHERE ai_level IS NOT NULL;
DROP INDEX IF EXISTS idx_roles_ai_level;
ALTER TABLE roles DROP CONSTRAINT IF EXISTS roles_ai_level_shape;
ALTER TABLE roles DROP COLUMN IF EXISTS ai_level;
