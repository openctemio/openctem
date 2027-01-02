SET LOCAL lock_timeout = '2s';
DROP TRIGGER IF EXISTS zz_stamp_via_label ON asset_state_history;
DROP TRIGGER IF EXISTS zz_refuse_via_change ON asset_state_history;
ALTER TABLE asset_state_history DROP COLUMN IF EXISTS via_id;
