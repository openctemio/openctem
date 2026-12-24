-- How often a sensor repeated its first pairing step with the same
-- enrollment token (its answer got lost). A repeat replaces the open request
-- and carries the count on; the API stops accepting them at ten. A constant
-- default: no table rewrite and no backfill.
ALTER TABLE sensor_pairings ADD COLUMN IF NOT EXISTS repeats smallint NOT NULL DEFAULT 0;

COMMENT ON COLUMN sensor_pairings.repeats IS
    'Times the same sensor key repeated the start of this request with the same enrollment token.';
