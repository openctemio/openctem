-- Rows only a software link kept have no place in the old model.
DELETE FROM asset_technologies WHERE NOT in_set;
ALTER TABLE asset_technologies
    DROP COLUMN IF EXISTS in_set,
    DROP COLUMN IF EXISTS product_id;
ALTER TABLE asset_software DROP COLUMN IF EXISTS gone_at;
