SET LOCAL lock_timeout = '2s';
DROP TRIGGER IF EXISTS zz_stamp_via_label ON scan_runs;
DROP TRIGGER IF EXISTS zz_refuse_via_change ON scan_runs;
ALTER TABLE scan_runs DROP COLUMN IF EXISTS via_id;
