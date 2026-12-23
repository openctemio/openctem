-- The label column of remediation_tasks, remediation_task_events, scan_approval_requests (docs/architecture/via-label.md).
--
-- Live impact: a nullable column without a default changes the catalog only, no
-- row is rewritten. The statements need a short exclusive lock on each table. The
-- limit below keeps a wait for it short: while this file waits, new queries on
-- the table wait behind it. A failed try releases everything and the migration
-- runner tries again. The foreign key is NOT VALID and validated later.
SET LOCAL lock_timeout = '2s';

ALTER TABLE remediation_tasks
    ADD COLUMN via_id uuid,
    ADD CONSTRAINT fk_remediation_tasks_via FOREIGN KEY (via_id, tenant_id) REFERENCES via_labels (id, tenant_id) NOT VALID;
CREATE TRIGGER zz_stamp_via_label BEFORE INSERT ON remediation_tasks FOR EACH ROW
    WHEN (NEW.via_id IS NOT NULL OR COALESCE(current_setting('openctem.via_label', true), '') <> '')
    EXECUTE FUNCTION stamp_via_label();
CREATE TRIGGER zz_refuse_via_change BEFORE UPDATE OF via_id ON remediation_tasks FOR EACH ROW
    WHEN (OLD.via_id IS DISTINCT FROM NEW.via_id) EXECUTE FUNCTION refuse_via_change();
COMMENT ON COLUMN remediation_tasks.via_id IS
    'The label of the AI agent or API key that wrote the row (via_labels); null for a person, a scanner or a job.';

ALTER TABLE remediation_task_events
    ADD COLUMN via_id uuid,
    ADD CONSTRAINT fk_remediation_task_events_via FOREIGN KEY (via_id, tenant_id) REFERENCES via_labels (id, tenant_id) NOT VALID;
CREATE TRIGGER zz_stamp_via_label BEFORE INSERT ON remediation_task_events FOR EACH ROW
    WHEN (NEW.via_id IS NOT NULL OR COALESCE(current_setting('openctem.via_label', true), '') <> '')
    EXECUTE FUNCTION stamp_via_label();
CREATE TRIGGER zz_refuse_via_change BEFORE UPDATE OF via_id ON remediation_task_events FOR EACH ROW
    WHEN (OLD.via_id IS DISTINCT FROM NEW.via_id) EXECUTE FUNCTION refuse_via_change();
COMMENT ON COLUMN remediation_task_events.via_id IS
    'The label of the AI agent or API key that wrote the row (via_labels); null for a person, a scanner or a job.';

ALTER TABLE scan_approval_requests
    ADD COLUMN via_id uuid,
    ADD CONSTRAINT fk_scan_approval_requests_via FOREIGN KEY (via_id, tenant_id) REFERENCES via_labels (id, tenant_id) NOT VALID;
CREATE TRIGGER zz_stamp_via_label BEFORE INSERT ON scan_approval_requests FOR EACH ROW
    WHEN (NEW.via_id IS NOT NULL OR COALESCE(current_setting('openctem.via_label', true), '') <> '')
    EXECUTE FUNCTION stamp_via_label();
CREATE TRIGGER zz_refuse_via_change BEFORE UPDATE OF via_id ON scan_approval_requests FOR EACH ROW
    WHEN (OLD.via_id IS DISTINCT FROM NEW.via_id) EXECUTE FUNCTION refuse_via_change();
COMMENT ON COLUMN scan_approval_requests.via_id IS
    'The label of the AI agent or API key that wrote the row (via_labels); null for a person, a scanner or a job.';
