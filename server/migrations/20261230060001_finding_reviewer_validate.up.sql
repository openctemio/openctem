-- Every row is empty; VALIDATE takes no lock that blocks writes.
ALTER TABLE findings VALIDATE CONSTRAINT fk_findings_reviewer;
ALTER TABLE findings VALIDATE CONSTRAINT fk_findings_reviewer_by;
