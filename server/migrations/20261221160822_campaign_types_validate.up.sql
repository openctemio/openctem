-- Validates the type-key CHECKs added by campaign_types. Every existing row
-- holds the column default ('pentest' or 'fix'), so the check only reads; it
-- takes a share-update-exclusive lock, not a write lock.
ALTER TABLE pentest_campaigns VALIDATE CONSTRAINT chk_pentest_campaigns_type;
ALTER TABLE remediation_campaigns VALIDATE CONSTRAINT chk_remediation_campaigns_type;
