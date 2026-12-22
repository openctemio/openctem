SET LOCAL lock_timeout = '2s';
DROP TRIGGER IF EXISTS zz_stamp_via_label ON pentest_retests;
DROP TRIGGER IF EXISTS zz_refuse_via_change ON pentest_retests;
ALTER TABLE pentest_retests DROP COLUMN IF EXISTS via_id;
DROP TRIGGER IF EXISTS zz_stamp_via_label ON finding_retests;
DROP TRIGGER IF EXISTS zz_refuse_via_change ON finding_retests;
ALTER TABLE finding_retests DROP COLUMN IF EXISTS via_id;
