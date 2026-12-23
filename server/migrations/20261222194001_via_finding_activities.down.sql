SET LOCAL lock_timeout = '2s';
DROP TRIGGER IF EXISTS zz_stamp_via_label ON finding_activities;
DROP TRIGGER IF EXISTS zz_refuse_via_change ON finding_activities;
ALTER TABLE finding_activities DROP COLUMN IF EXISTS via_id;
