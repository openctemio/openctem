-- Validates the checks sensor_position added NOT VALID, as separate steps
-- (SHARE UPDATE EXCLUSIVE, no write lock).
ALTER TABLE sensors VALIDATE CONSTRAINT chk_sensors_position;
ALTER TABLE instance_enrollment_tokens VALIDATE CONSTRAINT chk_instance_enrollment_tokens_position;
ALTER TABLE commands VALIDATE CONSTRAINT chk_commands_sensor_position;
