DROP TRIGGER IF EXISTS trg_tenants_work_email ON tenants;
DROP FUNCTION IF EXISTS work_email_on_for_new_tenant();
DROP TABLE IF EXISTS work_email_due_sent;
DROP TABLE IF EXISTS work_email_sends;
DROP TABLE IF EXISTS work_email_queue;
DROP TABLE IF EXISTS work_email_settings;
ALTER TABLE notification_preferences DROP COLUMN IF EXISTS work_email;
