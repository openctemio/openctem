SET LOCAL lock_timeout = '2s';
DROP TABLE IF EXISTS asset_package_lists;
ALTER TABLE asset_software DROP COLUMN IF EXISTS observed_at;
