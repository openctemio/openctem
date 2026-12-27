-- When an organization last became active again (suspension lifted, deletion
-- canceled). A scheduled occurrence that passed before it was really missed; one
-- after it that starts late only waited for the scheduler
-- (docs/architecture/scan-lifecycle.md, "Scheduling an occurrence").
--
-- Live impact: ADD COLUMN without a default only changes the catalog (no table
-- rewrite, a brief lock). No data changes.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS active_since timestamptz;

COMMENT ON COLUMN tenants.active_since IS
    'When the organization last became active again; NULL = active since it was created.';
