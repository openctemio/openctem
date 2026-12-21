-- An import key must not outlive the column that confines it: without
-- "access" it would read as a read-only key carrying write scopes. Revoke
-- every import key first (few rows: keys are per service account).
UPDATE api_keys
   SET status = 'revoked', revoked_at = COALESCE(revoked_at, now()), updated_at = now()
 WHERE access = 'import' AND status <> 'revoked';

ALTER TABLE api_keys DROP CONSTRAINT IF EXISTS chk_api_keys_import_limits;
ALTER TABLE api_keys DROP CONSTRAINT IF EXISTS chk_api_keys_access;
ALTER TABLE api_keys DROP COLUMN IF EXISTS import_format;
ALTER TABLE api_keys DROP COLUMN IF EXISTS import_asset_group_id;
ALTER TABLE api_keys DROP COLUMN IF EXISTS access;
