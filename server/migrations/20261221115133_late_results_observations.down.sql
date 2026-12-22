ALTER TABLE ingest_reports DROP COLUMN IF EXISTS late_lease_epoch;
ALTER TABLE ingest_reports DROP COLUMN IF EXISTS late_command_id;
DROP TRIGGER IF EXISTS trg_command_lease_holder ON commands;
DROP FUNCTION IF EXISTS record_command_lease_holder();
DROP TABLE IF EXISTS command_lease_holders;
