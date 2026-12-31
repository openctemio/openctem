-- Every stored type and kind is one the old constraints allowed; VALIDATE takes
-- no write lock.
ALTER TABLE finding_activities VALIDATE CONSTRAINT chk_activity_type;
ALTER TABLE operations VALIDATE CONSTRAINT chk_operations_kind;
