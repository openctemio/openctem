-- The one-line sensor install command ends in "| sh". An organization whose
-- rules forbid that turns it off; Add sensor then shows every step instead.
-- A constant default: no table rewrite on a populated table.
ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS sensor_short_install_off BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN tenants.sensor_short_install_off IS
    'TRUE: the console and the API do not offer the one-line sensor install command. FALSE (default): offered.';
