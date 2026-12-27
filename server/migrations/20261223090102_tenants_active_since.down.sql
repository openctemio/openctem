-- expand-contract-ok: down migration; drops only the column the up added
ALTER TABLE tenants DROP COLUMN IF EXISTS active_since;
