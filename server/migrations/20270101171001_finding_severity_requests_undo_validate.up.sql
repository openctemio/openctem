SET LOCAL lock_timeout = '5s';

ALTER TABLE finding_severity_requests VALIDATE CONSTRAINT finding_severity_requests_undo_change_fk;
