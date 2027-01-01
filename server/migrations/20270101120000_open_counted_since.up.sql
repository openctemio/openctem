-- Informational findings are counted apart from the open count from now on.
-- Organizations that exist now are told when that began; later ones were
-- always counted this way (NULL). No finding and no stored figure changes.
ALTER TABLE dash_fact_status ADD COLUMN IF NOT EXISTS open_counted_since timestamptz;
COMMENT ON COLUMN dash_fact_status.open_counted_since IS
    'When informational findings started to be counted apart; NULL when they always were.';
INSERT INTO dash_fact_status AS s (tenant_id, open_counted_since)
SELECT id, NOW() FROM tenants WHERE id <> '00000000-0000-0000-0000-000000000000'
ON CONFLICT (tenant_id) DO UPDATE SET open_counted_since = EXCLUDED.open_counted_since
    WHERE s.open_counted_since IS NULL;
