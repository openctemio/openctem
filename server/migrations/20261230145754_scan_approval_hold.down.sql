ALTER TABLE tenants
    DROP COLUMN IF EXISTS scan_approval_hold_told,
    DROP COLUMN IF EXISTS scan_approval_hold_notices,
    DROP COLUMN IF EXISTS scan_approval_held_until;
