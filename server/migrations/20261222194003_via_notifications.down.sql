SET LOCAL lock_timeout = '2s';
DROP TRIGGER IF EXISTS zz_stamp_via_label ON notification_outbox;
DROP TRIGGER IF EXISTS zz_refuse_via_change ON notification_outbox;
ALTER TABLE notification_outbox DROP COLUMN IF EXISTS via_id;
DROP TRIGGER IF EXISTS zz_stamp_via_label ON notifications;
DROP TRIGGER IF EXISTS zz_refuse_via_change ON notifications;
ALTER TABLE notifications DROP COLUMN IF EXISTS via_id;
