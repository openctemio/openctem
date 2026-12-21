-- expand-contract-ok: down migration; drops only the column the up added
ALTER TABLE ticket_links DROP COLUMN IF EXISTS drift_checked_at;
