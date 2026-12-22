-- Import-only API keys (issue #4899): a service account's key may carry the
-- access "import", which the API serves on the finding upload route and its
-- result only. Optional limits: one asset group (findings land only on its
-- assets) and one format (or saved mapping).
--
-- Additive only. The new column has a constant default, so adding it rewrites
-- no row and takes only a short lock; existing keys read as "read" (today's
-- read-only keys). The checks are added NOT VALID (every existing row already
-- satisfies them: access = 'read', no limits) and are enforced on new rows.
-- No foreign key on the asset group: a deleted group must not turn a limited
-- key into an unlimited one (ON DELETE SET NULL would), and must not block
-- deleting the group; the API refuses an import whose group is gone.
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS access TEXT NOT NULL DEFAULT 'read';
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS import_asset_group_id UUID;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS import_format TEXT;

ALTER TABLE api_keys ADD CONSTRAINT chk_api_keys_access
    CHECK (access IN ('read', 'import')) NOT VALID;

-- The limits belong to import keys only, and the format is a short token.
ALTER TABLE api_keys ADD CONSTRAINT chk_api_keys_import_limits
    CHECK (
        (access = 'import' OR (import_asset_group_id IS NULL AND import_format IS NULL))
        AND (import_format IS NULL OR char_length(import_format) BETWEEN 1 AND 200)
    ) NOT VALID;

COMMENT ON COLUMN api_keys.access IS 'read: read-only key (GET/HEAD/OPTIONS); import: may only send finding uploads and read their result';
COMMENT ON COLUMN api_keys.import_asset_group_id IS 'Import keys: findings land only on assets of this group (same tenant); NULL = no limit';
COMMENT ON COLUMN api_keys.import_format IS 'Import keys: the only accepted upload format (a ctis format or mapping:<name>); NULL = any';
