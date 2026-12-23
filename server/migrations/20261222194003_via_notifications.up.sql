-- The label column of notifications, notification_outbox (docs/architecture/via-label.md).
--
-- Live impact: a nullable column without a default changes the catalog only, no
-- row is rewritten. The statements need a short exclusive lock on each table. The
-- limit below keeps a wait for it short: while this file waits, new queries on
-- the table wait behind it. A failed try releases everything and the migration
-- runner tries again. The foreign key is NOT VALID and validated later.
SET LOCAL lock_timeout = '2s';

ALTER TABLE notifications
    ADD COLUMN via_id uuid,
    ADD CONSTRAINT fk_notifications_via FOREIGN KEY (via_id, tenant_id) REFERENCES via_labels (id, tenant_id) NOT VALID;
CREATE TRIGGER zz_stamp_via_label BEFORE INSERT ON notifications FOR EACH ROW
    WHEN (NEW.via_id IS NOT NULL OR COALESCE(current_setting('openctem.via_label', true), '') <> '')
    EXECUTE FUNCTION stamp_via_label();
CREATE TRIGGER zz_refuse_via_change BEFORE UPDATE OF via_id ON notifications FOR EACH ROW
    WHEN (OLD.via_id IS DISTINCT FROM NEW.via_id) EXECUTE FUNCTION refuse_via_change();
COMMENT ON COLUMN notifications.via_id IS
    'The label of the AI agent or API key that wrote the row (via_labels); null for a person, a scanner or a job.';

ALTER TABLE notification_outbox
    ADD COLUMN via_id uuid,
    ADD CONSTRAINT fk_notification_outbox_via FOREIGN KEY (via_id, tenant_id) REFERENCES via_labels (id, tenant_id) NOT VALID;
CREATE TRIGGER zz_stamp_via_label BEFORE INSERT ON notification_outbox FOR EACH ROW
    WHEN (NEW.via_id IS NOT NULL OR COALESCE(current_setting('openctem.via_label', true), '') <> '')
    EXECUTE FUNCTION stamp_via_label();
CREATE TRIGGER zz_refuse_via_change BEFORE UPDATE OF via_id ON notification_outbox FOR EACH ROW
    WHEN (OLD.via_id IS DISTINCT FROM NEW.via_id) EXECUTE FUNCTION refuse_via_change();
COMMENT ON COLUMN notification_outbox.via_id IS
    'The label of the AI agent or API key that wrote the row (via_labels); null for a person, a scanner or a job.';
