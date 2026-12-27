-- Every stored type is one the old constraint allowed; VALIDATE takes no write
-- lock.
ALTER TABLE finding_activities VALIDATE CONSTRAINT chk_activity_type;
