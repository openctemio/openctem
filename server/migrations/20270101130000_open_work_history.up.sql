-- The stored history learns the split of the open count: the findings to work
-- on, and the informational ones beside them. findings_open keeps what it
-- counted and is never rewritten.
--
-- risk_snapshots.findings_open_work: NULL = not known for that day.
-- work_recounted_at: set when the value was recounted later from finding
-- history (open-work-recount), NULL when it was counted on the day.
-- dash_open_day.informational: NULL on days written before.
--
-- Live impact: nullable columns only (no rewrite, no row changes).
ALTER TABLE risk_snapshots
    ADD COLUMN IF NOT EXISTS findings_open_work integer,
    ADD COLUMN IF NOT EXISTS work_recounted_at timestamptz;
ALTER TABLE dash_open_day ADD COLUMN IF NOT EXISTS informational integer;

COMMENT ON COLUMN risk_snapshots.findings_open_work IS
    'The part of findings_open that is not informational; NULL = not known.';
COMMENT ON COLUMN risk_snapshots.work_recounted_at IS
    'When findings_open_work was recounted from finding history; NULL = counted on the day.';
COMMENT ON COLUMN risk_snapshots.open_rule IS
    'Counting rule of the open counts: NULL = held, compliance and private program findings counted; 2 = left out; 3 = as 2, and the work is stored apart.';
COMMENT ON COLUMN dash_open_day.informational IS
    'The part of open_count that is informational; NULL = not known.';
