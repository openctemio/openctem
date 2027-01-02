ALTER TABLE dash_open_day DROP COLUMN IF EXISTS informational;
ALTER TABLE risk_snapshots
    DROP COLUMN IF EXISTS work_recounted_at,
    DROP COLUMN IF EXISTS findings_open_work;
COMMENT ON COLUMN risk_snapshots.open_rule IS
    'Counting rule of the open counts: NULL = held, compliance and private program findings counted; 2 = left out.';
